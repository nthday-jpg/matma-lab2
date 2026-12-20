#include "cli/commands/api_client.hpp"

#include <httplib.h>

namespace cli
{
namespace
{
using json = nlohmann::json;

httplib::Headers auth_headers(const State& state)
{
  return httplib::Headers{{"Authorization", "Bearer " + state.token}};
}

bool api_error(const httplib::Result& res, std::string& err)
{
  if (!res)
  {
    err = "cannot reach server: " + httplib::to_string(res.error());
    return false;
  }
  if (res->status < 400)
    return true;

  std::string code;
  std::string message;
  const json j = json::parse(res->body, nullptr, false);
  if (!j.is_discarded() && j.is_object() && j.contains("error") && j["error"].is_object())
  {
    const auto& e = j["error"];
    if (e.contains("code") && e["code"].is_string())
      code = e["code"].get<std::string>();
    if (e.contains("message") && e["message"].is_string())
      message = e["message"].get<std::string>();
  }
  err = "HTTP " + std::to_string(res->status);
  if (!code.empty())
    err += " " + code;
  if (!message.empty())
    err += ": " + message;
  return false;
}

bool parse_response(const httplib::Result& res, json& out, std::string& err)
{
  if (!api_error(res, err))
    return false;
  out = json();
  if (res->body.empty())
    return true;
  out = json::parse(res->body, nullptr, false);
  if (out.is_discarded())
  {
    err = "server returned invalid JSON";
    return false;
  }
  return true;
}
}  // namespace

bool api_post(const std::string& server, const std::string& path, const State* state,
              const nlohmann::json& body, nlohmann::json& out, std::string& err)
{
  httplib::Client cli(server);
  httplib::Headers headers;
  if (state != nullptr)
    headers = auth_headers(*state);
  const httplib::Result res = cli.Post(path, headers, body.dump(), "application/json");
  return parse_response(res, out, err);
}

bool api_get(const std::string& server, const std::string& path, const State& state,
             nlohmann::json& out, std::string& err)
{
  httplib::Client cli(server);
  const httplib::Result res = cli.Get(path, auth_headers(state));
  return parse_response(res, out, err);
}

bool api_delete(const std::string& server, const std::string& path, const State& state,
                std::string& err)
{
  httplib::Client cli(server);
  const httplib::Result res = cli.Delete(path, auth_headers(state));
  return api_error(res, err);
}
}  // namespace cli
