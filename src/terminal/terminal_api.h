/**
 * @file src/terminal/terminal_api.h
 * @brief Remote terminal for paired clients over the nvhttp HTTPS port.
 *
 * The host runs a shell in a Windows pseudoconsole (ConPTY) as the signed-in
 * console user and relays its bytes; the client draws the terminal itself.
 * Every route sits behind nvhttp's paired-client certificate check, and the
 * feature stays off until `remote_terminal_enabled = enabled`.
 *
 *   GET    /api/v1/terminal/capability
 *            -> {"version":1,"enabled":bool,"available":bool,"reason":"..."}
 *   POST   /api/v1/terminal/sessions            {"cols":80,"rows":24}
 *            -> 201 {"id":"<hex>"}
 *   GET    /api/v1/terminal/sessions/<id>/output?offset=<n>
 *            -> text/event-stream; replays buffered output from byte offset n:
 *               event: start   data: <first offset sent>
 *               event: data    id: <offset after chunk>   data: <base64 bytes>
 *               event: exit    data: <exit code>
 *   POST   /api/v1/terminal/sessions/<id>/input   raw bytes for the shell
 *   POST   /api/v1/terminal/sessions/<id>/resize  {"cols":120,"rows":40}
 *   DELETE /api/v1/terminal/sessions/<id>
 *
 * A session outlives its output stream for a while, so a client whose network
 * drops can reattach with the last offset it saw and lose nothing.
 */
#pragma once

#include <functional>
#include <memory>
#include <string_view>

#include "src/http/server.h"

namespace terminal_api {
  using https_server_t = web::Server<web::PairedHTTPS>;
  using resp_https_t = std::shared_ptr<https_server_t::Response>;
  using req_https_t = std::shared_ptr<https_server_t::Request>;
  using paired_fn = std::function<bool(std::string_view client_uuid)>;

  /// Register the /api/v1/terminal/* routes and start session housekeeping.
  void
  register_routes(https_server_t &server, paired_fn is_paired);

  /// End every terminal session and stop housekeeping.
  void
  stop_all();
}  // namespace terminal_api
