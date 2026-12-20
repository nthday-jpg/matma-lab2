#include "cli/state.hpp"

#include <json.hpp>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace
{
std::string env_value(const char* name)
{
  const char* value = std::getenv(name);
  return value != nullptr ? std::string(value) : std::string();
}

bool read_string(const nlohmann::json& obj, const char* key, std::string& out)
{
  auto it = obj.find(key);
  if (it == obj.end() || !it->is_string())
    return false;
  out = it->get<std::string>();
  return true;
}

void set_owner_only_permissions(const std::filesystem::path& path)
{
#ifndef _WIN32
  ::chmod(path.c_str(), S_IRUSR | S_IWUSR);
#else
  (void)path;
#endif
}
}  // namespace


std::string default_state_path()
{
  const std::string override_path = env_value("NOTEAPP_STATE");
  if (!override_path.empty())
    return override_path;

  std::string home = env_value("HOME");
#ifdef _WIN32
  if (home.empty())
    home = env_value("USERPROFILE");
#endif
  if (home.empty())
    return ".noteapp/state.json";

  std::filesystem::path p(home);
  p /= ".noteapp";
  p /= "state.json";
  return p.string();
}


bool load_state(const std::string& path, State& out)
{
  std::ifstream in(path, std::ios::binary);
  if (!in)
    return false;

  std::ostringstream ss;
  ss << in.rdbuf();
  if (!in.good() && !in.eof())
    return false;

  nlohmann::json j = nlohmann::json::parse(ss.str(), nullptr, false);
  if (j.is_discarded() || !j.is_object())
    return false;

  State parsed;
  if (!read_string(j, "server_url", parsed.server_url) ||
      !read_string(j, "token", parsed.token) || !read_string(j, "username", parsed.username) ||
      !read_string(j, "salt_kek", parsed.salt_kek) ||
      !read_string(j, "wrapped_master", parsed.wrapped_master) ||
      !read_string(j, "wrapped_priv", parsed.wrapped_priv))
    return false;

  if (parsed.server_url.empty())
    parsed.server_url = "http://127.0.0.1:8080";
  out = std::move(parsed);
  return true;
}


bool save_state(const std::string& path, const State& state)
{
  std::error_code ec;
  const std::filesystem::path target(path);
  const std::filesystem::path parent = target.parent_path();
  if (!parent.empty())
  {
    std::filesystem::create_directories(parent, ec);
    if (ec)
      return false;
  }

#ifndef _WIN32
  ::umask(077);
#endif

  nlohmann::json j = {
      {"server_url", state.server_url},     {"token", state.token},
      {"username", state.username},         {"salt_kek", state.salt_kek},
      {"wrapped_master", state.wrapped_master}, {"wrapped_priv", state.wrapped_priv},
  };

  const std::filesystem::path tmp = target.string() + ".tmp";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out)
      return false;
    out << j.dump(2) << '\n';
    out.flush();
    if (!out)
    {
      out.close();
      std::filesystem::remove(tmp, ec);
      return false;
    }
  }
  set_owner_only_permissions(tmp);
  std::filesystem::rename(tmp, target, ec);
  if (ec)
  {
    std::filesystem::remove(target, ec);
    ec.clear();
    std::filesystem::rename(tmp, target, ec);
    if (ec)
    {
      std::filesystem::remove(tmp, ec);
      return false;
    }
  }
  set_owner_only_permissions(target);
  return true;
}
