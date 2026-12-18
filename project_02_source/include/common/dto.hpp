#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include <json.hpp>

// Mã lỗi JSON — xem docs/api.md §1.2.
constexpr const char* E_BAD_REQUEST = "E_BAD_REQUEST";
constexpr const char* E_AUTH = "E_AUTH";
constexpr const char* E_FORBIDDEN = "E_FORBIDDEN";
constexpr const char* E_NOT_FOUND = "E_NOT_FOUND";
constexpr const char* E_CONFLICT = "E_CONFLICT";
constexpr const char* E_EXPIRED = "E_EXPIRED";

// Kích thước byte thô sau khi decode base64url — xem docs/api.md §1.1.
constexpr std::size_t SALT_LEN = 16;
constexpr std::size_t PUBKEY_LEN = 32;
constexpr std::size_t NONCE_LEN = 12;
constexpr std::size_t KEY_LEN = 32;
constexpr std::size_t GCM_TAG_LEN = 16;
constexpr std::size_t WRAPPED_KEY_LEN = NONCE_LEN + KEY_LEN + GCM_TAG_LEN;  // 60
constexpr std::size_t MAX_CIPHERTEXT_LEN = 10 * 1024 * 1024;
constexpr std::size_t MAX_AAD_LEN = 512;

struct User {
  std::int64_t id = 0;
  std::string username;
  std::string pass_hash;
  std::string salt_pw;
  std::string salt_kek;
  std::string pubkey;
  std::string wrapped_master;
  std::string wrapped_priv;
  std::int64_t created_at = 0;
};

struct Note {
  std::string id;
  std::int64_t owner_id = 0;
  std::string nonce;
  std::string ciphertext;
  std::string aad;
  std::string wrapped_key;
  std::int64_t created_at = 0;
};

struct Share {
  std::string id;
  std::string note_id;
  std::int64_t sender_id = 0;
  std::string recipient;
  std::string eph_pub;
  std::string nonce;
  std::string ciphertext;
  std::string aad;
  std::int64_t expires_at = 0;
  std::int64_t max_views = 1;
  std::int64_t views = 0;
  bool revoked = false;
};

// {"error":{"code":"E_...","message":"..."}}
nlohmann::json error_body(std::string_view code, std::string_view message);
