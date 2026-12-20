#include "crypto/crypto.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <climits>
#include <string>


void secure_zero(void* ptr, std::size_t len)
{
  if (ptr == nullptr || len == 0)
    return;
  volatile auto* p = static_cast<volatile std::uint8_t*>(ptr);
  while (len-- > 0)
    *p++ = 0;
}


bool random_bytes(std::uint8_t* out, std::size_t len)
{
  if (len == 0)
    return true;
  if (out == nullptr || len > static_cast<std::size_t>(INT_MAX))
    return false;
  return RAND_bytes(out, static_cast<int>(len)) == 1;
}


Key32 random_key()
{
  Key32 key{};
  if (!random_bytes(key.data(), key.size()))
    secure_zero(key.data(), key.size());
  return key;
}


std::string random_hex(std::size_t byte_len)
{
  if (byte_len == 0)
    return {};
  Bytes bytes(byte_len);
  if (!random_bytes(bytes.data(), bytes.size()))
    return {};

  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(byte_len * 2, '0');
  for (std::size_t i = 0; i < byte_len; ++i)
  {
    out[2 * i] = kHex[bytes[i] >> 4];
    out[2 * i + 1] = kHex[bytes[i] & 0x0F];
  }
  secure_zero(bytes.data(), bytes.size());
  return out;
}


bool scrypt(std::string_view password, const std::uint8_t* salt, std::size_t salt_len,
            Key32& out_key)
{
  if (salt == nullptr && salt_len > 0)
    return false;
  int ok = EVP_PBE_scrypt(password.data(), password.size(), salt, salt_len, SCRYPT_N,
                          SCRYPT_R, SCRYPT_P, SCRYPT_MAX_MEM, out_key.data(), out_key.size());
  return ok == 1;
}


bool aes256_gcm_encrypt(const std::uint8_t*, const std::uint8_t*, const std::uint8_t*,
                        std::size_t, const std::uint8_t*, std::size_t, Bytes&)
{
  return false;
}


bool aes256_gcm_decrypt(const std::uint8_t*, const std::uint8_t*, const std::uint8_t*,
                        std::size_t, const std::uint8_t*, std::size_t, Bytes&)
{
  return false;
}


bool wrap_key(const Key32&, const Key32&, std::string_view, Bytes&)
{
  return false;
}


bool unwrap_key(const Key32&, const Bytes&, std::string_view, Key32&)
{
  return false;
}


bool hmac_sha256(const std::uint8_t* key, std::size_t key_len, const std::uint8_t* data,
                 std::size_t data_len, Key32& out_mac)
{
  if (key == nullptr || key_len > static_cast<std::size_t>(INT_MAX))
    return false;
  if (data == nullptr && data_len > 0)
    return false;
  unsigned int out_len = 0;
  if (HMAC(EVP_sha256(), key, static_cast<int>(key_len), data, data_len, out_mac.data(),
           &out_len) == nullptr)
    return false;
  return out_len == out_mac.size();
}


bool hkdf_sha256(const std::uint8_t*, std::size_t, const std::uint8_t*, std::size_t,
                 const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t)
{
  return false;
}


bool constant_time_equal(const std::uint8_t* a, const std::uint8_t* b, std::size_t len)
{
  if (len == 0)
    return true;
  if (a == nullptr || b == nullptr)
    return false;
  return CRYPTO_memcmp(a, b, len) == 0;
}


bool x25519_generate(Key32&, Key32&)
{
  return false;
}


bool x25519_public_from_private(const Key32&, Key32&)
{
  return false;
}


bool x25519_shared(const Key32&, const Key32&, Key32&)
{
  return false;
}
