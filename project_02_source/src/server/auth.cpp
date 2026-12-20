#include "auth.hpp"

#include <json.hpp>

#include <ctime>
#include <string>
#include <vector>

#include "common/base64.hpp"
#include "crypto/crypto.hpp"

namespace
{
std::vector<std::string_view> split_dot(std::string_view s)
{
  std::vector<std::string_view> parts;
  std::size_t start = 0;
  while (true)
  {
    std::size_t pos = s.find('.', start);
    if (pos == std::string_view::npos)
    {
      parts.push_back(s.substr(start));
      break;
    }
    parts.push_back(s.substr(start, pos - start));
    start = pos + 1;
  }
  return parts;
}

}  // namespace


std::string hash_password(std::string_view password, std::string_view salt_pw_b64,
                          std::string_view pepper)
{
  Bytes salt;
  if (!base64_decode(salt_pw_b64, salt) || salt.size() != SALT_LEN)
    return {};

  std::string input;
  input.reserve(password.size() + pepper.size());
  input.append(password);
  input.append(pepper);

  Key32 key{};
  bool ok = scrypt(input, salt.data(), salt.size(), key);
  secure_zero(input.data(), input.size());
  if (!ok)
    return {};

  Bytes raw(key.begin(), key.end());
  secure_zero(key.data(), key.size());
  std::string encoded = base64_encode(raw);
  secure_zero(raw.data(), raw.size());
  return encoded;
}


std::string random_token_b64(std::size_t len)
{
  Bytes raw(len);
  if (!random_bytes(raw.data(), raw.size()))
    return {};
  std::string out = base64_encode(raw);
  secure_zero(raw.data(), raw.size());
  return out;
}


std::string sign_jwt(const ServerConfig& cfg, const JwtClaims& claims)
{
  const std::string header_b64 = base64_encode(std::string_view(R"({"alg":"HS256","typ":"JWT"})"));

  nlohmann::json payload = {
      {"sub", claims.username},
      {"uid", claims.user_id},
      {"iat", claims.issued_at},
      {"exp", claims.expires_at},
  };
  const std::string payload_b64 = base64_encode(payload.dump());
  const std::string signing_input = header_b64 + "." + payload_b64;

  Key32 mac{};
  if (!hmac_sha256(reinterpret_cast<const std::uint8_t*>(cfg.jwt_secret.data()),
                   cfg.jwt_secret.size(),
                   reinterpret_cast<const std::uint8_t*>(signing_input.data()),
                   signing_input.size(), mac))
    return {};

  Bytes raw_mac(mac.begin(), mac.end());
  secure_zero(mac.data(), mac.size());
  std::string sig_b64 = base64_encode(raw_mac);
  secure_zero(raw_mac.data(), raw_mac.size());
  return signing_input + "." + sig_b64;
}


bool verify_jwt(const ServerConfig& cfg, std::string_view token, JwtClaims& out)
{
  auto parts = split_dot(token);
  if (parts.size() != 3 || parts[0].empty() || parts[1].empty() || parts[2].empty())
    return false;

  Bytes header_raw;
  Bytes sig_raw;
  if (!base64_decode(parts[0], header_raw) || !base64_decode(parts[2], sig_raw))
    return false;
  if (sig_raw.size() != KEY_LEN)
    return false;

  auto header = nlohmann::json::parse(header_raw.begin(), header_raw.end(), nullptr, false);
  if (header.is_discarded() || !header.is_object() || header.value("alg", "") != "HS256" ||
      header.value("typ", "") != "JWT")
    return false;

  std::string signing_input(parts[0]);
  signing_input += ".";
  signing_input += parts[1];

  Key32 expected{};
  if (!hmac_sha256(reinterpret_cast<const std::uint8_t*>(cfg.jwt_secret.data()),
                   cfg.jwt_secret.size(),
                   reinterpret_cast<const std::uint8_t*>(signing_input.data()),
                   signing_input.size(), expected))
    return false;

  bool sig_ok = constant_time_equal(sig_raw.data(), expected.data(), KEY_LEN);
  secure_zero(expected.data(), expected.size());
  if (!sig_ok)
    return false;

  Bytes payload_raw;
  if (!base64_decode(parts[1], payload_raw))
    return false;
  auto payload = nlohmann::json::parse(payload_raw.begin(), payload_raw.end(), nullptr, false);
  if (payload.is_discarded() || !payload.is_object() || !payload.contains("sub") ||
      !payload.contains("uid") || !payload.contains("iat") || !payload.contains("exp"))
    return false;
  if (!payload["sub"].is_string() || !payload["uid"].is_number_integer() ||
      !payload["iat"].is_number_integer() || !payload["exp"].is_number_integer())
    return false;

  std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
  std::int64_t exp = payload["exp"].get<std::int64_t>();
  if (exp <= now)
    return false;

  out.user_id = payload["uid"].get<std::int64_t>();
  out.username = payload["sub"].get<std::string>();
  out.issued_at = payload["iat"].get<std::int64_t>();
  out.expires_at = exp;
  return true;
}


bool constant_time_equal(std::string_view a, std::string_view b)
{
  if (a.size() != b.size())
    return false;
  return ::constant_time_equal(reinterpret_cast<const std::uint8_t*>(a.data()),
                               reinterpret_cast<const std::uint8_t*>(b.data()), a.size());
}
