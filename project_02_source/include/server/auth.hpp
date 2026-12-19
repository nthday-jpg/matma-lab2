#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "common/dto.hpp"

struct ServerConfig {
  std::string pepper;                    // env PEPPER (bắt buộc)
  std::string jwt_secret;                // env JWT_SECRET (bắt buộc, >= 32 byte)
  std::int64_t jwt_ttl_seconds = 86400;  // env NOTEAPP_JWT_TTL
  std::string bind_addr = "127.0.0.1";   // env NOTEAPP_BIND
  std::int64_t port = 8080;              // env NOTEAPP_PORT
  std::string db_path = "noteapp.db";    // env NOTEAPP_DB
  std::string public_url;                // env NOTEAPP_PUBLIC_URL
};

struct JwtClaims {
  std::int64_t user_id = 0;
  std::string username;
  std::int64_t issued_at = 0;
  std::int64_t expires_at = 0;
};

// base64(scrypt(password || pepper, salt_pw_b64, N=32768, r=8, p=1, dkLen=32)).
std::string hash_password(std::string_view password, std::string_view salt_pw_b64,
                          std::string_view pepper);

// base64 của len byte ngẫu nhiên (salt_pw).
std::string random_token_b64(std::size_t len);

// hex của len byte ngẫu nhiên (share_id).
std::string random_token_hex(std::size_t len);

// JWT HS256 theo docs/api.md §1.3.
std::string sign_jwt(const ServerConfig& cfg, const JwtClaims& claims);
bool verify_jwt(const ServerConfig& cfg, std::string_view token, JwtClaims& out);

bool constant_time_equal(std::string_view a, std::string_view b);
