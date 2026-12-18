#include "crypto/crypto.hpp"

// TODO(B): cài đặt toàn bộ wrapper OpenSSL theo docs/api.md §1.4–§1.6.

void secure_zero(void* ptr, std::size_t len) {
  if (ptr == nullptr || len == 0) return;
  volatile auto* p = static_cast<volatile std::uint8_t*>(ptr);
  while (len-- > 0) *p++ = 0;
}

bool random_bytes(std::uint8_t*, std::size_t) { return false; }
Key32 random_key() { return {}; }

bool scrypt(std::string_view, const std::uint8_t*, std::size_t, Key32&) { return false; }

bool aes256_gcm_encrypt(const std::uint8_t*, const std::uint8_t*, const std::uint8_t*,
                        std::size_t, const std::uint8_t*, std::size_t, Bytes&) {
  return false;
}

bool aes256_gcm_decrypt(const std::uint8_t*, const std::uint8_t*, const std::uint8_t*,
                        std::size_t, const std::uint8_t*, std::size_t, Bytes&) {
  return false;
}

bool wrap_key(const Key32&, const Key32&, std::string_view, Bytes&) { return false; }
bool unwrap_key(const Key32&, const Bytes&, std::string_view, Key32&) { return false; }

bool hmac_sha256(const std::uint8_t*, std::size_t, const std::uint8_t*, std::size_t, Key32&) {
  return false;
}

bool hkdf_sha256(const std::uint8_t*, std::size_t, const std::uint8_t*, std::size_t,
                 const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t) {
  return false;
}

bool constant_time_equal(const std::uint8_t*, const std::uint8_t*, std::size_t) { return false; }

bool x25519_generate(Key32&, Key32&) { return false; }
bool x25519_public_from_private(const Key32&, Key32&) { return false; }
bool x25519_shared(const Key32&, const Key32&, Key32&) { return false; }
