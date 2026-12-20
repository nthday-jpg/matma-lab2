#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <string>
#include <thread>

#include <httplib.h>

#include "api.hpp"
#include "auth.hpp"
#include "db.hpp"

namespace
{
std::string env_or(const char* name, const std::string& fallback)
{
  const char* value = std::getenv(name);
  return value ? value : fallback;
}

std::int64_t env_i64(const char* name, std::int64_t fallback)
{
  const char* value = std::getenv(name);
  if (value == nullptr || *value == '\0')
    return fallback;
  try
  {
    return std::stoll(value);
  }
  catch (...)
  {
    return fallback;
  }
}

std::int64_t now_seconds()
{
  return static_cast<std::int64_t>(std::time(nullptr));
}

}  // namespace


int main()
{
  ServerConfig cfg;
  cfg.pepper = env_or("PEPPER", "");
  cfg.jwt_secret = env_or("JWT_SECRET", "");
  cfg.bind_addr = env_or("NOTEAPP_BIND", "127.0.0.1");
  cfg.port = env_i64("NOTEAPP_PORT", 8080);
  cfg.db_path = env_or("NOTEAPP_DB", "noteapp.db");
  cfg.jwt_ttl_seconds = env_i64("NOTEAPP_JWT_TTL", 86400);
  cfg.public_url = env_or("NOTEAPP_PUBLIC_URL", "");

  if (cfg.pepper.empty())
  {
    std::cerr << "PEPPER is required\n";
    return 1;
  }
  if (cfg.jwt_secret.size() < 32)
  {
    std::cerr << "JWT_SECRET is required and must be at least 32 bytes\n";
    return 1;
  }

  if (cfg.public_url.empty())
    cfg.public_url = "http://" + cfg.bind_addr + ":" + std::to_string(cfg.port);

  Database db;
  std::string err;
  if (!db.open(cfg.db_path, &err))
  {
    std::cerr << "cannot open database " << cfg.db_path << ": " << err << "\n";
    return 1;
  }

  httplib::Server server;
  register_routes(server, db, cfg);

  std::atomic<bool> stop{false};
  std::thread cleanup(
      [&]
      {
        while (!stop.load())
        {
          std::this_thread::sleep_for(std::chrono::seconds(60));
          if (stop.load())
            break;
          db.delete_expired_shares(now_seconds() - 300);
        }
      });

  std::cout << "noteapp-server listening on " << cfg.bind_addr << ":" << cfg.port << "\n";
  bool ok = server.listen(cfg.bind_addr, static_cast<int>(cfg.port));

  stop.store(true);
  if (cleanup.joinable())
    cleanup.join();
  db.close();

  if (!ok)
  {
    std::cerr << "server failed to listen\n";
    return 1;
  }
  return 0;
}
