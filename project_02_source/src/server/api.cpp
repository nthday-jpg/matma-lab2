#include "api.hpp"

#include <httplib.h>

// TODO(A): cài đặt các route /api/* theo docs/api.md §2:
//   POST   /api/register, /api/login
//   GET    /api/me, /api/users/{name}/pubkey
//   POST   /api/notes, GET /api/notes, GET/DELETE /api/notes/{id}
//   POST   /api/shares, GET/DELETE /api/shares/{id}
// Middleware: kiểm tra Authorization: Bearer <JWT> -> gắn username/user_id vào request.

void register_routes(httplib::Server&, Database&, const ServerConfig&) {}
