// Security-focused unit tests: AES-GCM, key wrapping, HKDF, X25519, scrypt,
// password hashing, JWT and base64 validation.
//
// Build/run via CTest from project_02_source:
//   cmake --preset dev
//   cmake --build --preset dev
//   ctest --test-dir build/dev --output-on-failure

#include <json.hpp>

#include "common/base64.hpp"
#include "common/dto.hpp"
#include "crypto/crypto.hpp"
#include "server/auth.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <ctime>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace
{
int g_failures = 0;

void check(bool condition, const char* expression, const char* file, int line)
{
  if (!condition)
  {
    std::cerr << "FAIL " << file << ':' << line << ": " << expression << '\n';
    ++g_failures;
  }
}

#define CHECK(expr) check((expr), #expr, __FILE__, __LINE__)

int hex_value(char c)
{
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

Bytes from_hex(std::string_view hex)
{
  Bytes out;
  if (hex.size() % 2 != 0)
    return out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2)
  {
    const int hi = hex_value(hex[i]);
    const int lo = hex_value(hex[i + 1]);
    if (hi < 0 || lo < 0)
      return {};
    out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
  }
  return out;
}

Bytes bytes_of(const std::string& text)
{
  return Bytes(text.begin(), text.end());
}

std::string to_string(const Bytes& bytes)
{
  return std::string(bytes.begin(), bytes.end());
}

std::vector<std::string> split_token(std::string_view token)
{
  std::vector<std::string> parts;
  std::size_t start = 0;
  while (true)
  {
    const std::size_t dot = token.find('.', start);
    if (dot == std::string_view::npos)
    {
      parts.emplace_back(token.substr(start));
      break;
    }
    parts.emplace_back(token.substr(start, dot - start));
    start = dot + 1;
  }
  return parts;
}

void test_aes_gcm_authentication()
{
  Key32 key{};
  for (std::size_t i = 0; i < key.size(); ++i)
    key[i] = static_cast<std::uint8_t>(i);

  const std::array<std::uint8_t, NONCE_LEN> nonce = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
  const Bytes plaintext = bytes_of("top secret payload");
  const Bytes aad = bytes_of("note-id-123");
  Bytes ciphertext;
  CHECK(aes256_gcm_encrypt(key.data(), nonce.data(), plaintext.data(), plaintext.size(),
                           aad.data(), aad.size(), ciphertext));
  CHECK(ciphertext.size() == plaintext.size() + GCM_TAG_LEN);

  Bytes decrypted;
  CHECK(aes256_gcm_decrypt(key.data(), nonce.data(), ciphertext.data(), ciphertext.size(),
                           aad.data(), aad.size(), decrypted));
  CHECK(decrypted == plaintext);

  // Any ciphertext/tag/AAD/nonce change must fail authentication.
  Bytes tampered_ciphertext = ciphertext;
  tampered_ciphertext[0] ^= 0x01;
  decrypted.clear();
  CHECK(!aes256_gcm_decrypt(key.data(), nonce.data(), tampered_ciphertext.data(),
                            tampered_ciphertext.size(), aad.data(), aad.size(), decrypted));

  Bytes tampered_tag = ciphertext;
  tampered_tag.back() ^= 0x80;
  decrypted.clear();
  CHECK(!aes256_gcm_decrypt(key.data(), nonce.data(), tampered_tag.data(), tampered_tag.size(),
                            aad.data(), aad.size(), decrypted));

  Bytes tampered_aad = aad;
  tampered_aad[0] ^= 0x01;
  decrypted.clear();
  CHECK(!aes256_gcm_decrypt(key.data(), nonce.data(), ciphertext.data(), ciphertext.size(),
                            tampered_aad.data(), tampered_aad.size(), decrypted));

  std::array<std::uint8_t, NONCE_LEN> wrong_nonce = nonce;
  wrong_nonce[0] ^= 0x01;
  decrypted.clear();
  CHECK(!aes256_gcm_decrypt(key.data(), wrong_nonce.data(), ciphertext.data(), ciphertext.size(),
                            aad.data(), aad.size(), decrypted));

  Key32 wrong_key = key;
  wrong_key[0] ^= 0x01;
  decrypted.clear();
  CHECK(!aes256_gcm_decrypt(wrong_key.data(), nonce.data(), ciphertext.data(), ciphertext.size(),
                            aad.data(), aad.size(), decrypted));

  // Too-short input (missing tag) must be rejected.
  decrypted.clear();
  CHECK(!aes256_gcm_decrypt(key.data(), nonce.data(), ciphertext.data(), GCM_TAG_LEN - 1,
                            aad.data(), aad.size(), decrypted));
}

void test_wrap_key_authentication()
{
  Key32 kek{};
  Key32 note_key{};
  for (std::size_t i = 0; i < kek.size(); ++i)
  {
    kek[i] = static_cast<std::uint8_t>(i + 1);
    note_key[i] = static_cast<std::uint8_t>(0xA0 + i);
  }
  const std::string aad = "noteapp:wrap:note:0123456789abcdef0123456789abcdef";

  Bytes blob;
  CHECK(wrap_key(kek, note_key, aad, blob));
  CHECK(blob.size() == WRAPPED_KEY_LEN);

  Key32 unwrapped{};
  CHECK(unwrap_key(kek, blob, aad, unwrapped));
  CHECK(constant_time_equal(unwrapped.data(), note_key.data(), note_key.size()));

  Key32 wrong_kek = kek;
  wrong_kek[0] ^= 0x01;
  CHECK(!unwrap_key(wrong_kek, blob, aad, unwrapped));
  CHECK(!unwrap_key(kek, blob, "noteapp:wrap:note:different", unwrapped));

  Bytes tampered = blob;
  tampered[20] ^= 0x01;
  CHECK(!unwrap_key(kek, tampered, aad, unwrapped));

  Bytes truncated(blob.begin(), blob.end() - 1);
  CHECK(!unwrap_key(kek, truncated, aad, unwrapped));
}

void test_hkdf_rfc5869_case1()
{
  // RFC 5869, Appendix A.1 (SHA-256).
  const Bytes ikm = from_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
  const Bytes salt = from_hex("000102030405060708090a0b0c");
  const Bytes info = from_hex("f0f1f2f3f4f5f6f7f8f9");
  const Bytes expected =
      from_hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
               "34007208d5b887185865");
  CHECK(ikm.size() == 22);
  CHECK(salt.size() == 13);
  CHECK(info.size() == 10);
  CHECK(expected.size() == 42);

  std::vector<std::uint8_t> okm(expected.size());
  CHECK(hkdf_sha256(ikm.data(), ikm.size(), salt.data(), salt.size(), info.data(), info.size(),
                    okm.data(), okm.size()));
  CHECK(std::equal(okm.begin(), okm.end(), expected.begin()));

  std::vector<std::uint8_t> different_salt(expected.size());
  CHECK(hkdf_sha256(ikm.data(), ikm.size(), salt.data(), salt.size() - 1, info.data(),
                    info.size(), different_salt.data(), different_salt.size()));
  CHECK(different_salt != okm);

  std::vector<std::uint8_t> different_info(expected.size());
  CHECK(hkdf_sha256(ikm.data(), ikm.size(), salt.data(), salt.size(), info.data(),
                    info.size() - 1, different_info.data(), different_info.size()));
  CHECK(different_info != okm);
}

void test_x25519_symmetry_and_low_order()
{
  Key32 priv_a{};
  Key32 pub_a{};
  Key32 priv_b{};
  Key32 pub_b{};
  CHECK(x25519_generate(priv_a, pub_a));
  CHECK(x25519_generate(priv_b, pub_b));

  Key32 derived_pub{};
  CHECK(x25519_public_from_private(priv_a, derived_pub));
  CHECK(constant_time_equal(derived_pub.data(), pub_a.data(), pub_a.size()));

  Key32 shared_ab{};
  Key32 shared_ba{};
  CHECK(x25519_shared(priv_a, pub_b, shared_ab));
  CHECK(x25519_shared(priv_b, pub_a, shared_ba));
  CHECK(constant_time_equal(shared_ab.data(), shared_ba.data(), shared_ab.size()));
  CHECK(!constant_time_equal(shared_ab.data(), priv_a.data(), shared_ab.size()));

  // All-zero public key has low order; OpenSSL must reject the derivation.
  Key32 zero_pub{};
  Key32 rejected{};
  CHECK(!x25519_shared(priv_a, zero_pub, rejected));
}

void test_scrypt_and_zeroization()
{
  const std::string password = "correct horse battery staple";
  const std::array<std::uint8_t, SALT_LEN> salt = {0, 1, 2, 3, 4, 5, 6, 7,
                                                   8, 9, 10, 11, 12, 13, 14, 15};
  Key32 first{};
  Key32 second{};
  CHECK(scrypt(password, salt.data(), salt.size(), first));
  CHECK(scrypt(password, salt.data(), salt.size(), second));
  CHECK(constant_time_equal(first.data(), second.data(), first.size()));

  std::array<std::uint8_t, SALT_LEN> other_salt = salt;
  other_salt[0] ^= 0x01;
  Key32 third{};
  CHECK(scrypt(password, other_salt.data(), other_salt.size(), third));
  CHECK(!constant_time_equal(first.data(), third.data(), first.size()));

  std::array<std::uint8_t, 32> buffer{};
  buffer.fill(0xAA);
  secure_zero(buffer.data(), buffer.size());
  for (std::uint8_t byte : buffer)
    CHECK(byte == 0);
  secure_zero(nullptr, 10);  // must be a no-op
  secure_zero(buffer.data(), 0);
}

void test_password_hash_and_constant_time_equal()
{
  const ServerConfig cfg{"pepper-one", "0123456789abcdef0123456789abcdef", 86400, "127.0.0.1",
                         8080, "test.db", "http://127.0.0.1:8080"};
  const Bytes salt_bytes = from_hex("000102030405060708090a0b0c0d0e0f");
  const std::string salt = base64_encode(salt_bytes);

  const std::string h1 = hash_password("password123", salt, cfg.pepper);
  const std::string h2 = hash_password("password123", salt, cfg.pepper);
  const std::string h_wrong_password = hash_password("password124", salt, cfg.pepper);
  const std::string h_wrong_pepper = hash_password("password123", salt, "pepper-two");
  CHECK(!h1.empty());
  CHECK(h1 == h2);
  CHECK(h1 != h_wrong_password);
  CHECK(h1 != h_wrong_pepper);

  CHECK(constant_time_equal(std::string_view("same"), std::string_view("same")));
  CHECK(!constant_time_equal(std::string_view("same"), std::string_view("different")));
  CHECK(!constant_time_equal(std::string_view("same"), std::string_view("sam")));
}

void test_jwt_tampering_and_expiry()
{
  const ServerConfig cfg{"pepper", "0123456789abcdef0123456789abcdef", 3600, "127.0.0.1", 8080,
                         "test.db", "http://127.0.0.1:8080"};
  const ServerConfig other_cfg{"pepper", "fedcba9876543210fedcba9876543210", 3600, "127.0.0.1",
                               8080, "test.db", "http://127.0.0.1:8080"};

  const std::int64_t now = static_cast<std::int64_t>(std::time(nullptr));
  JwtClaims claims;
  claims.user_id = 7;
  claims.username = "alice";
  claims.issued_at = now;
  claims.expires_at = now + 3600;

  const std::string token = sign_jwt(cfg, claims);
  CHECK(!token.empty());

  JwtClaims verified;
  CHECK(verify_jwt(cfg, token, verified));
  CHECK(verified.user_id == 7);
  CHECK(verified.username == "alice");

  CHECK(!verify_jwt(other_cfg, token, verified));  // wrong signing secret

  // Tamper with the payload but keep the original signature.
  auto parts = split_token(token);
  CHECK(parts.size() == 3);
  Bytes payload_raw;
  CHECK(base64_decode(parts[1], payload_raw));
  auto payload = nlohmann::json::parse(payload_raw.begin(), payload_raw.end(), nullptr, false);
  CHECK(!payload.is_discarded());
  payload["sub"] = "mallory";
  const std::string tampered = parts[0] + "." + base64_encode(payload.dump()) + "." + parts[2];
  CHECK(!verify_jwt(cfg, tampered, verified));

  // Change the algorithm header to "none" and keep the signature.
  const std::string none_header =
      base64_encode(std::string_view(R"({"alg":"none","typ":"JWT"})"));
  const std::string none_token = none_header + "." + parts[1] + "." + parts[2];
  CHECK(!verify_jwt(cfg, none_token, verified));

  // Expired token.
  JwtClaims expired = claims;
  expired.issued_at = now - 7200;
  expired.expires_at = now - 1;
  const std::string expired_token = sign_jwt(cfg, expired);
  CHECK(!verify_jwt(cfg, expired_token, verified));
}

void test_base64_strict_validation()
{
  Bytes decoded;
  CHECK(base64_decode("YQ==", decoded));
  CHECK(to_string(decoded) == "a");
  CHECK(base64_decode("YWJj", decoded));
  CHECK(to_string(decoded) == "abc");

  CHECK(!is_valid_base64("AAA"));      // bad length
  CHECK(!is_valid_base64("AAA@"));     // invalid alphabet
  CHECK(!is_valid_base64("A==="));     // too much padding
  CHECK(!is_valid_base64("AA=A"));     // padding in the middle
  CHECK(is_valid_base64("YWJjZA=="));
}
}  // namespace

int main()
{
  test_aes_gcm_authentication();
  test_wrap_key_authentication();
  test_hkdf_rfc5869_case1();
  test_x25519_symmetry_and_low_order();
  test_scrypt_and_zeroization();
  test_password_hash_and_constant_time_equal();
  test_jwt_tampering_and_expiry();
  test_base64_strict_validation();

  if (g_failures == 0)
  {
    std::cout << "security unit tests: all checks passed\n";
    return 0;
  }
  std::cerr << "security unit tests: " << g_failures << " check(s) failed\n";
  return 1;
}
