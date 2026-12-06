/**
 * @file src/terminal/terminal_api.cpp
 * @brief Remote terminal for paired clients over the nvhttp HTTPS port.
 */
#include "terminal_api.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <atomic>
#include <cstdint>
#include <ctime>
#include <cwchar>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "src/config.h"
#include "src/logging.h"
#include "src/utility.h"

#ifdef _WIN32
  #include <windows.h>
  #include <userenv.h>

  #include "src/platform/windows/misc.h"
#endif

using namespace std::literals;

namespace terminal_api {
  namespace {
    constexpr std::size_t kMaxSessionsPerClient = 8;
    constexpr std::size_t kMaxSessions = 16;
    constexpr std::size_t kReplayBytes = 1 << 20;  ///< output kept so a client can reattach
    constexpr std::size_t kReplayChunk = 48 * 1024;  ///< replay goes out in pieces; each write must finish within the stream timeout
    constexpr std::size_t kMaxTitle = 200;
    constexpr std::size_t kMaxInputBytes = 64 * 1024;
    constexpr auto kExitedLifetime = 1min;  ///< how long an exit waits to be collected
    constexpr auto kKeepalive = 15s;
    constexpr auto kHousekeeping = 5s;

    using steady_t = std::chrono::steady_clock;

    const web::CaseInsensitiveMultimap json_headers {
      { "Content-Type", "application/json" },
      { "Cache-Control", "no-store" },
    };

    void
    reply(const resp_https_t &resp, web::StatusCode status, const nlohmann::json &body) {
      resp->write(status, body.dump(), json_headers);
    }

    void
    reply_error(const resp_https_t &resp, web::StatusCode status, std::string_view error) {
      reply(resp, status, nlohmann::json { { "error", error } });
    }

    std::string
    base64(std::string_view bytes) {
      if (bytes.empty()) return {};
      std::string out(4 * ((bytes.size() + 2) / 3), '\0');
      const int n = EVP_EncodeBlock(
        reinterpret_cast<unsigned char *>(out.data()),
        reinterpret_cast<const unsigned char *>(bytes.data()),
        static_cast<int>(bytes.size()));
      out.resize(n < 0 ? 0 : static_cast<std::size_t>(n));
      return out;
    }

    std::string
    random_id() {
      unsigned char raw[16];
      if (RAND_bytes(raw, sizeof(raw)) != 1) return {};
      static constexpr char hex[] = "0123456789abcdef";
      std::string id;
      for (auto b : raw) {
        id += hex[b >> 4];
        id += hex[b & 0xF];
      }
      return id;
    }

    struct dims_t {
      short cols;
      short rows;
    };

    std::optional<dims_t>
    parse_dims(const std::string &body) {
      auto json = nlohmann::json::parse(body, nullptr, false);
      if (json.is_discarded() || !json.is_object()) return std::nullopt;
      const auto cols = json.find("cols");
      const auto rows = json.find("rows");
      if (cols == json.end() || rows == json.end() || !cols->is_number_integer() || !rows->is_number_integer()) return std::nullopt;
      const auto c = cols->get<long long>();
      const auto r = rows->get<long long>();
      if (c < 2 || c > 1000 || r < 2 || r > 500) return std::nullopt;
      return dims_t { static_cast<short>(c), static_cast<short>(r) };
    }

#ifdef _WIN32
    // The shell runs in a headless conhost that we start ourselves, with the
    // user's token, instead of through CreatePseudoConsole. CreatePseudoConsole
    // would start conhost as Sunshine (SYSTEM), and a console host above the
    // shell's integrity level refuses calls such as WriteConsoleInput from it:
    // libuv needs that call to leave line mode, so programs like Claude Code
    // stopped reading keys after their first raw-mode switch. Win32-OpenSSH
    // starts conhost the same way.

    /// conhost's PTY signal for a new size: three little-endian u16, {8, cols, rows}.
    constexpr std::uint16_t kPtySignalResize = 8;

    /// Windows 10 1809 is the first conhost with --headless; it is also the first kernel32 with CreatePseudoConsole.
    bool
    supported() {
      static const bool ok = [] {
        auto kernel = GetModuleHandleW(L"kernel32.dll");
        return kernel && GetProcAddress(kernel, "CreatePseudoConsole") != nullptr;
      }();
      return ok;
    }

    std::wstring
    conhost_path() {
      wchar_t dir[MAX_PATH] {};
      const UINT length = GetSystemDirectoryW(dir, MAX_PATH);
      if (!length || length >= MAX_PATH) return L"C:\\Windows\\System32\\conhost.exe";
      return std::wstring { dir, length } + L"\\conhost.exe";
    }

    void
    close_handle(HANDLE &handle) {
      if (handle && handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
      handle = nullptr;
    }
#else
    bool
    supported() {
      return false;
    }
#endif

    struct session_t {
      std::string id;
      std::string client_uuid;
      int number = 0;  ///< 1, 2, ... per client, so a client can label its shells
      std::int64_t created = 0;  ///< unix time

      std::mutex mu;  ///< guards everything below it
      dims_t dims {};
      std::string title;  ///< the last window title the shell set (OSC 0/2)
      std::string title_tail;  ///< an unfinished title sequence from the previous chunk
      std::string replay;  ///< the last kReplayBytes of output
      std::uint64_t replay_start = 0;  ///< stream offset of replay[0]
      resp_https_t reader;  ///< the attached output stream, if any
      steady_t::time_point detached_since = steady_t::now();
      steady_t::time_point last_keepalive = steady_t::now();
      std::optional<long long> exit_code;  ///< set once the shell has exited and its output is drained
      steady_t::time_point exited_at;
      bool exit_delivered = false;
      bool killed = false;

#ifdef _WIN32
      std::mutex input_mu;
      HANDLE input = nullptr;  ///< our end of conhost's input pipe
      HANDLE output = nullptr;  ///< our end of conhost's output pipe
      HANDLE signal = nullptr;  ///< our end of conhost's signal pipe; closing it shuts conhost down
      HANDLE process = nullptr;  ///< conhost, the shell's parent
      HANDLE job = nullptr;

      ~session_t() {
        close_handle(input);
        close_handle(output);
        close_handle(signal);
        close_handle(process);
        close_handle(job);  // kill-on-close takes down anything the shell left behind
      }
#endif

      std::uint64_t
      end_offset() const {
        return replay_start + replay.size();
      }

      bool
      reader_alive() const {
        return reader && !reader->closed();
      }

      /// Send a frame to the attached reader; the caller holds `mu`.
      void
      send_locked(const std::string &frame) {
        if (!reader_alive()) return;
        try {
          *reader << frame;
          reader->send();
        }
        catch (const std::exception &e) {
          BOOST_LOG(debug) << "Terminal: output stream write failed: "sv << e.what();
          detach_locked();
        }
      }

      void
      detach_locked() {
        reader.reset();
        detached_since = steady_t::now();
      }

      void
      send_exit_locked() {
        if (!exit_code || !reader_alive()) return;
        send_locked("event: exit\ndata: " + std::to_string(*exit_code) + "\n\n");
        exit_delivered = true;
        detach_locked();
      }

      /// Remember the window title the shell sets; the caller holds `mu`.
      void
      scan_title_locked(std::string_view bytes) {
        std::string text = std::move(title_tail);
        title_tail.clear();
        text.append(bytes);
        std::size_t pos = 0;
        while ((pos = text.find("\x1b]", pos)) != std::string::npos) {
          if (pos + 4 > text.size()) break;  // unfinished: keep it for the next chunk
          const char kind = text[pos + 2];
          if ((kind != '0' && kind != '2') || text[pos + 3] != ';') {
            pos += 2;
            continue;
          }
          const auto end = text.find_first_of("\x07\x1b", pos + 4);
          if (end == std::string::npos) {
            if (text.size() - pos > 1024) {  // not a title after all
              pos += 2;
              continue;
            }
            break;
          }
          title = text.substr(pos + 4, std::min(end - pos - 4, kMaxTitle));
          pos = end;
        }
        if (pos != std::string::npos && pos < text.size()) {
          title_tail = text.substr(pos);
        }
        else if (!text.empty() && text.back() == '\x1b') {
          title_tail = "\x1b";
        }
      }

      void
      append_output(std::string_view bytes) {
        std::lock_guard lock { mu };
        scan_title_locked(bytes);
        replay.append(bytes);
        if (replay.size() > kReplayBytes) {
          const auto drop = replay.size() - kReplayBytes;
          replay.erase(0, drop);
          replay_start += drop;
        }
        send_locked("event: data\nid: " + std::to_string(end_offset()) + "\ndata: " + base64(bytes) + "\n\n");
      }

      void
      kill() {
        std::lock_guard lock { mu };
        if (killed) return;
        killed = true;
#ifdef _WIN32
        if (!job || !TerminateJobObject(job, 1)) {
          if (process) TerminateProcess(process, 1);
        }
#endif
      }
    };

    struct registry_t {
      std::mutex mu;
      std::map<std::string, std::shared_ptr<session_t>> sessions;
      paired_fn is_paired;
      std::condition_variable wake;
      bool stopping = false;
      std::thread housekeeper;

      ~registry_t() {
        {
          std::lock_guard lock { mu };
          stopping = true;
        }
        wake.notify_all();
        if (housekeeper.joinable()) housekeeper.join();
      }
    };

    /// How long a shell nobody is attached to keeps running; nullopt keeps it until Sunshine stops.
    std::optional<std::chrono::minutes>
    detached_lifetime() {
      const int minutes = config::nvhttp.remote_terminal_detached_minutes;
      if (minutes <= 0) return std::nullopt;
      return std::chrono::minutes { minutes };
    }

    registry_t &
    registry() {
      static registry_t r;
      return r;
    }

    /// A session that has not been ended; the caller holds the registry lock.
    bool
    is_live(session_t &session) {
      std::lock_guard lock { session.mu };
      return !session.killed;
    }

    std::shared_ptr<session_t>
    find_session(const std::string &id, const std::string &client_uuid) {
      auto &r = registry();
      std::lock_guard lock { r.mu };
      const auto it = r.sessions.find(id);
      if (it == r.sessions.end() || it->second->client_uuid != client_uuid) return nullptr;
      return it->second;
    }

#ifdef _WIN32
    /// Read the shell's output until conhost exits (it does when the shell does), then report the exit.
    void
    pump_output(std::shared_ptr<session_t> session) {
      std::string buffer(16 * 1024, '\0');
      DWORD read = 0;
      while (ReadFile(session->output, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr) && read) {
        session->append_output(std::string_view { buffer.data(), read });
      }
      DWORD code = 0;
      WaitForSingleObject(session->process, 5000);
      GetExitCodeProcess(session->process, &code);

      std::lock_guard lock { session->mu };
      session->exit_code = code == STILL_ACTIVE ? 0 : code;
      session->exited_at = steady_t::now();
      BOOST_LOG(info) << "Terminal: session "sv << session->id.substr(0, 8) << " ended with code "sv << *session->exit_code;
      session->send_exit_locked();
    }

    struct spawn_error_t {
      web::StatusCode status;
      std::string error;
    };

    std::variant<std::shared_ptr<session_t>, spawn_error_t>
    spawn(const std::string &client_uuid, dims_t dims) {
      if (!supported()) return spawn_error_t { web::StatusCode::service_unavailable, "unsupported" };

      HANDLE token = nullptr;
      if (platf::is_running_as_system()) {
        token = platf::retrieve_users_token(config::nvhttp.remote_terminal_elevated);
        if (!token) return spawn_error_t { web::StatusCode::service_unavailable, "no_user" };
      }
      auto token_guard = util::fail_guard([&token] { close_handle(token); });

      auto session = std::make_shared<session_t>();
      session->id = random_id();
      session->client_uuid = client_uuid;
      if (session->id.empty()) return spawn_error_t { web::StatusCode::internal_server_error, "random_failed" };

      // conhost gets the far ends of three pipes; our ends stay private.
      SECURITY_ATTRIBUTES inheritable { sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE };
      HANDLE child_input = nullptr, child_output = nullptr, child_signal = nullptr;
      auto child_guard = util::fail_guard([&] {
        close_handle(child_input);
        close_handle(child_output);
        close_handle(child_signal);
      });
      if (!CreatePipe(&child_input, &session->input, &inheritable, 0) ||
          !CreatePipe(&session->output, &child_output, &inheritable, 0) ||
          !CreatePipe(&child_signal, &session->signal, &inheritable, 0)) {
        return spawn_error_t { web::StatusCode::internal_server_error, "pipe_failed" };
      }
      for (HANDLE ours : { session->input, session->output, session->signal }) {
        SetHandleInformation(ours, HANDLE_FLAG_INHERIT, 0);
      }

      // Only these three handles are inherited, whatever else Sunshine has open.
      HANDLE inherited[] { child_input, child_output, child_signal };
      SIZE_T attr_size = 0;
      InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
      std::vector<std::uint8_t> attr_storage(attr_size);
      auto attrs = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_storage.data());
      if (!InitializeProcThreadAttributeList(attrs, 1, 0, &attr_size)) {
        return spawn_error_t { web::StatusCode::internal_server_error, "attributes_failed" };
      }
      auto attr_guard = util::fail_guard([attrs] { DeleteProcThreadAttributeList(attrs); });
      if (!UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited), nullptr, nullptr)) {
        return spawn_error_t { web::StatusCode::internal_server_error, "attributes_failed" };
      }

      STARTUPINFOEXW startup {};
      startup.StartupInfo.cb = sizeof(startup);
      startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
      startup.StartupInfo.hStdInput = child_input;
      startup.StartupInfo.hStdOutput = child_output;
      startup.StartupInfo.hStdError = child_output;
      startup.lpAttributeList = attrs;

      void *environment = nullptr;
      std::wstring profile_dir;
      if (token) {
        if (!CreateEnvironmentBlock(&environment, token, FALSE)) environment = nullptr;
        DWORD length = 0;
        GetUserProfileDirectoryW(token, nullptr, &length);
        if (length) {
          profile_dir.resize(length);
          if (GetUserProfileDirectoryW(token, profile_dir.data(), &length))
            profile_dir.resize(wcslen(profile_dir.c_str()));
          else
            profile_dir.clear();
        }
      }
      auto env_guard = util::fail_guard([environment] {
        if (environment) DestroyEnvironmentBlock(environment);
      });

      std::wstring shell = platf::from_utf8(config::nvhttp.remote_terminal_command);
      if (shell.empty()) shell = L"powershell.exe -NoLogo";
      const auto conhost = conhost_path();
      wchar_t signal_arg[32] {};
      swprintf(signal_arg, 32, L"0x%llx", static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(child_signal)));
      std::wstring command = L"\"" + conhost + L"\" --headless --width " + std::to_wstring(dims.cols) +
                             L" --height " + std::to_wstring(dims.rows) + L" --signal " + signal_arg + L" -- " + shell;

      // conhost would title the console with its own path; name it after the shell instead.
      std::wstring title = shell.front() == L'"' ? shell.substr(1, shell.find(L'"', 1) - 1) : shell.substr(0, shell.find(L' '));
      startup.StartupInfo.lpTitle = title.data();

      session->job = CreateJobObjectW(nullptr, nullptr);
      if (session->job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits {};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(session->job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));
      }

      const DWORD flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW | (environment ? CREATE_UNICODE_ENVIRONMENT : 0);
      const wchar_t *cwd = profile_dir.empty() ? nullptr : profile_dir.c_str();
      PROCESS_INFORMATION process {};
      const BOOL created = token ?
                             CreateProcessAsUserW(token, conhost.c_str(), command.data(), nullptr, nullptr, TRUE, flags, environment, cwd, &startup.StartupInfo, &process) :
                             CreateProcessW(conhost.c_str(), command.data(), nullptr, nullptr, TRUE, flags, environment, cwd, &startup.StartupInfo, &process);
      if (!created) {
        const auto last_error = GetLastError();
        BOOST_LOG(error) << "Terminal: could not start ["sv << config::nvhttp.remote_terminal_command << "]: "sv << last_error;
        return spawn_error_t { web::StatusCode::internal_server_error, "spawn_failed" };
      }
      if (session->job && !AssignProcessToJobObject(session->job, process.hProcess)) {
        BOOST_LOG(warning) << "Terminal: could not put the shell in its job: "sv << GetLastError();
      }
      ResumeThread(process.hThread);
      CloseHandle(process.hThread);
      session->process = process.hProcess;
      // conhost has its copies; without ours, the output pipe ends when conhost does.

      std::thread(pump_output, session).detach();
      return session;
    }
#endif

    void
    housekeeping() {
      auto &r = registry();
      std::unique_lock lock { r.mu };
      while (!r.stopping) {
        r.wake.wait_for(lock, kHousekeeping);
        if (r.stopping) break;

        const auto now = steady_t::now();
        for (auto it = r.sessions.begin(); it != r.sessions.end();) {
          auto &session = it->second;
          if (r.is_paired && !r.is_paired(session->client_uuid)) {
            BOOST_LOG(info) << "Terminal: ending session "sv << session->id.substr(0, 8) << ", its client is no longer paired"sv;
            session->kill();
          }

          bool erase = false;
          bool idle = false;
          {
            std::lock_guard session_lock { session->mu };
            if (session->reader && session->reader->closed()) session->detach_locked();
            if (session->exit_code) {
              erase = session->exit_delivered || now - session->exited_at > kExitedLifetime;
            }
            else if (!session->reader) {
              const auto lifetime = detached_lifetime();
              idle = lifetime && !session->killed && now - session->detached_since > *lifetime;
            }
            else if (now - session->last_keepalive >= kKeepalive) {
              session->last_keepalive = now;
              session->send_locked(": keepalive\n\n");
            }
          }
          if (idle) {
            BOOST_LOG(info) << "Terminal: ending session "sv << session->id.substr(0, 8) << ", nobody has attached for "sv
                            << config::nvhttp.remote_terminal_detached_minutes << " minutes"sv;
            session->kill();
          }
          it = erase ? r.sessions.erase(it) : std::next(it);
        }
      }
    }

    bool
    authorize(const resp_https_t &resp, const req_https_t &req, bool require_enabled = true) {
      const auto &r = registry();
      if (req->client_uuid.empty() || !r.is_paired || !r.is_paired(req->client_uuid)) {
        reply_error(resp, web::StatusCode::unauthorized, "pairing_required");
        return false;
      }
      if (require_enabled && !config::nvhttp.remote_terminal_enabled) {
        reply_error(resp, web::StatusCode::forbidden, "disabled");
        return false;
      }
      return true;
    }

    void
    capability(resp_https_t resp, req_https_t req) {
      if (!authorize(resp, req, false)) return;
      const bool enabled = config::nvhttp.remote_terminal_enabled;
      const bool available = enabled && supported();
      reply(resp, web::StatusCode::ok, nlohmann::json {
                                         { "version", 2 },
                                         { "enabled", enabled },
                                         { "available", available },
                                         { "detached_minutes", config::nvhttp.remote_terminal_detached_minutes },
                                         { "reason", !enabled ? "disabled" : available ? "ready" :
                                                                                         "unsupported" },
                                       });
    }

    void
    create(resp_https_t resp, req_https_t req) {
      if (!authorize(resp, req)) return;
      const auto dims = parse_dims(req->content.string());
      if (!dims) return reply_error(resp, web::StatusCode::bad_request, "bad_size");

      auto &r = registry();
      {
        std::lock_guard lock { r.mu };
        // A session ended a moment ago stays until housekeeping collects it; it does not count.
        const auto mine = std::count_if(r.sessions.begin(), r.sessions.end(), [&](const auto &entry) {
          return entry.second->client_uuid == req->client_uuid && is_live(*entry.second);
        });
        if (r.sessions.size() >= kMaxSessions || static_cast<std::size_t>(mine) >= kMaxSessionsPerClient) {
          return reply_error(resp, web::StatusCode::too_many_requests, "too_many_sessions");
        }
      }

#ifdef _WIN32
      auto result = spawn(req->client_uuid, *dims);
      if (auto *failure = std::get_if<spawn_error_t>(&result)) {
        return reply_error(resp, failure->status, failure->error);
      }
      auto session = std::get<std::shared_ptr<session_t>>(std::move(result));
      {
        std::lock_guard lock { r.mu };
        // The lowest number this client is not using.
        std::vector<bool> used(kMaxSessions + 2, false);
        for (const auto &[id, other] : r.sessions) {
          if (other->client_uuid == req->client_uuid && other->number > 0 && static_cast<std::size_t>(other->number) < used.size() && is_live(*other)) used[other->number] = true;
        }
        int number = 1;
        while (static_cast<std::size_t>(number) < used.size() - 1 && used[number]) ++number;
        session->number = number;
        session->created = static_cast<std::int64_t>(std::time(nullptr));
        {
          std::lock_guard session_lock { session->mu };
          session->dims = *dims;
        }
        r.sessions.emplace(session->id, session);
      }
      BOOST_LOG(info) << "Terminal: started session "sv << session->id.substr(0, 8) << " ("sv << dims->cols << 'x' << dims->rows << ')';
      reply(resp, web::StatusCode::created, nlohmann::json { { "id", session->id }, { "number", session->number } });
#else
      reply_error(resp, web::StatusCode::service_unavailable, "unsupported");
#endif
    }

    void
    list(resp_https_t resp, req_https_t req) {
      if (!authorize(resp, req)) return;
      auto sessions = nlohmann::json::array();
      auto &r = registry();
      {
        std::lock_guard lock { r.mu };
        for (const auto &[id, session] : r.sessions) {
          if (session->client_uuid != req->client_uuid) continue;
          std::lock_guard session_lock { session->mu };
          if (session->killed) continue;
          sessions.push_back({
            { "id", session->id },
            { "number", session->number },
            { "title", session->title },
            { "created", session->created },
            { "cols", session->dims.cols },
            { "rows", session->dims.rows },
            { "attached", session->reader_alive() },
            { "exited", session->exit_code.has_value() },
          });
        }
      }
      std::sort(sessions.begin(), sessions.end(), [](const auto &a, const auto &b) { return a["number"].template get<int>() < b["number"].template get<int>(); });
      reply(resp, web::StatusCode::ok, nlohmann::json { { "sessions", std::move(sessions) } });
    }

    void
    output(resp_https_t resp, req_https_t req) {
      if (!authorize(resp, req)) return;
      auto session = find_session(req->path_match[1].str(), req->client_uuid);
      if (!session) return reply_error(resp, web::StatusCode::not_found, "no_session");

      std::uint64_t offset = 0;
      const auto args = req->parse_query_string();
      if (const auto it = args.find("offset"); it != args.end()) {
        try {
          offset = std::stoull(it->second);
        }
        catch (...) {
          return reply_error(resp, web::StatusCode::bad_request, "bad_offset");
        }
      }

      std::lock_guard lock { session->mu };
      if (session->reader) {
        // A newer stream wins: the old one is from a connection that dropped.
        session->detach_locked();
      }
      resp->close_connection_after_response = true;
      resp->write(web::CaseInsensitiveMultimap {
        { "Content-Type", "text/event-stream" },
        { "Cache-Control", "no-cache" },
        { "X-Accel-Buffering", "no" },
      });
      resp->send();
      session->reader = std::move(resp);
      session->last_keepalive = steady_t::now();

      auto start = std::clamp(offset, session->replay_start, session->end_offset());
      if (start == session->replay_start && session->replay_start > 0) {
        // Older output was dropped, so the buffer starts mid-line, maybe mid-sequence; skip to the next line.
        const auto newline = session->replay.find('\n');
        if (newline != std::string::npos && newline < 4096) start += newline + 1;
      }
      session->send_locked("event: start\ndata: " + std::to_string(start) + "\n\n");
      while (start < session->end_offset() && session->reader_alive()) {
        const auto piece = std::string_view { session->replay }.substr(start - session->replay_start, kReplayChunk);
        start += piece.size();
        session->send_locked("event: data\nid: " + std::to_string(start) + "\ndata: " + base64(piece) + "\n\n");
      }
      session->send_exit_locked();
    }

    void
    input(resp_https_t resp, req_https_t req) {
      if (!authorize(resp, req)) return;
      auto session = find_session(req->path_match[1].str(), req->client_uuid);
      if (!session) return reply_error(resp, web::StatusCode::not_found, "no_session");
      const auto bytes = req->content.string();
      if (bytes.size() > kMaxInputBytes) return reply_error(resp, web::StatusCode::payload_too_large, "too_large");

#ifdef _WIN32
      std::lock_guard lock { session->input_mu };
      std::size_t sent = 0;
      while (sent < bytes.size()) {
        DWORD written = 0;
        if (!WriteFile(session->input, bytes.data() + sent, static_cast<DWORD>(bytes.size() - sent), &written, nullptr)) {
          return reply_error(resp, web::StatusCode::gone, "session_ended");
        }
        sent += written;
      }
#endif
      resp->write(web::StatusCode::no_content);
    }

    void
    resize(resp_https_t resp, req_https_t req) {
      if (!authorize(resp, req)) return;
      auto session = find_session(req->path_match[1].str(), req->client_uuid);
      if (!session) return reply_error(resp, web::StatusCode::not_found, "no_session");
      const auto dims = parse_dims(req->content.string());
      if (!dims) return reply_error(resp, web::StatusCode::bad_request, "bad_size");

#ifdef _WIN32
      std::lock_guard lock { session->mu };
      if (session->exit_code || !session->signal) return reply_error(resp, web::StatusCode::gone, "session_ended");
      const std::uint16_t packet[3] { kPtySignalResize, static_cast<std::uint16_t>(dims->cols), static_cast<std::uint16_t>(dims->rows) };
      DWORD written = 0;
      WriteFile(session->signal, packet, sizeof(packet), &written, nullptr);
      session->dims = *dims;
#endif
      resp->write(web::StatusCode::no_content);
    }

    void
    remove(resp_https_t resp, req_https_t req) {
      if (!authorize(resp, req, false)) return;
      auto session = find_session(req->path_match[1].str(), req->client_uuid);
      if (!session) return reply_error(resp, web::StatusCode::not_found, "no_session");
      BOOST_LOG(info) << "Terminal: client closed session "sv << session->id.substr(0, 8);
      {
        std::lock_guard lock { session->mu };
        session->exit_delivered = true;  // the client asked for it; no need to tell it
        session->detach_locked();
      }
      session->kill();
      resp->write(web::StatusCode::no_content);
    }
  }  // namespace

  void
  register_routes(https_server_t &server, paired_fn is_paired) {
    auto &r = registry();
    {
      std::lock_guard lock { r.mu };
      r.is_paired = std::move(is_paired);
      r.stopping = false;
      if (!r.housekeeper.joinable()) r.housekeeper = std::thread(housekeeping);
    }

    constexpr auto session_path = "^/api/v1/terminal/sessions/([0-9a-f]{32})"sv;
    server.resource["^/api/v1/terminal/capability$"]["GET"] = capability;
    server.resource["^/api/v1/terminal/sessions$"]["GET"] = list;
    server.resource["^/api/v1/terminal/sessions$"]["POST"] = create;
    server.resource[std::string { session_path } + "/output$"]["GET"] = output;
    server.resource[std::string { session_path } + "/input$"]["POST"] = input;
    server.resource[std::string { session_path } + "/resize$"]["POST"] = resize;
    server.resource[std::string { session_path } + "$"]["DELETE"] = remove;
  }

  void
  stop_all() {
    auto &r = registry();
    std::thread housekeeper;
    std::map<std::string, std::shared_ptr<session_t>> sessions;
    {
      std::lock_guard lock { r.mu };
      r.stopping = true;
      housekeeper = std::move(r.housekeeper);
      sessions = std::move(r.sessions);
      r.sessions.clear();
    }
    r.wake.notify_all();
    if (housekeeper.joinable()) housekeeper.join();
    for (auto &[id, session] : sessions) {
      {
        std::lock_guard lock { session->mu };
        session->detach_locked();
      }
      session->kill();
    }
  }
}  // namespace terminal_api
