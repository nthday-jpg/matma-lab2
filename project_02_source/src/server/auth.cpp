#include "auth.hpp"

#include "crypto/crypto.hpp"

// TODO(A): gọi wrapper trong crypto/crypto.hpp (scrypt, hmac_sha256, constant_time_equal)
// để cài đặt password hash, JWT HS256, so sánh constant-time.
// Không #include <openssl/...> trực tiếp trong tầng server.

std::string hash_password(std::string_view, std::string_view, std::string_view) { return {}; }

std::string random_token_b64(std::size_t) { return {}; }

std::string random_token_hex(std::size_t len) { return random_hex(len); }

std::string sign_jwt(const ServerConfig&, const JwtClaims&) { return {}; }

bool verify_jwt(const ServerConfig&, std::string_view, JwtClaims&) { return false; }

bool constant_time_equal(std::string_view, std::string_view) { return false; }
