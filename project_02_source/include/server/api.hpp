#pragma once

#include "auth.hpp"
#include "db.hpp"

namespace httplib {
class Server;
}

// Đăng ký toàn bộ route /api/* (docs/api.md §2) lên httplib::Server.
void register_routes(httplib::Server& server, Database& db, const ServerConfig& cfg);
