#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// Ranh giới DUY NHẤT che OpenSSL. Không file nào khác được #include <openssl/...>.
using Bytes = std::vector<std::uint8_t>;
using Key32 = std::array<std::uint8_t, 32>;

// Tham số scrypt cố định — docs/api.md §1.4.
constexpr unsigned long long SCRYPT_N = 32768;
constexpr unsigned long long SCRYPT_R = 8;
constexpr unsigned long long SCRYPT_P = 1;
constexpr unsigned long long SCRYPT_MAX_MEM = 64ULL * 1024 * 1024;

// Ghi đè vùng nhớ bằng 0 (dùng cho khóa/plaintext tạm).
void secure_zero(void* ptr, std::size_t len);

bool random_bytes(std::uint8_t* out, std::size_t len);
Key32 random_key();

// Chuỗi hex thường (2 ký tự/byte) của byte_len byte ngẫu nhiên.
// Dùng cho note_id/share_id; trả rỗng nếu random_bytes thất bại.
std::string random_hex(std::size_t byte_len);

// scrypt(password, salt) -> 32 byte (KEK hoặc password hash tùy phía gọi).
bool scrypt(std::string_view password, const std::uint8_t* salt, std::size_t salt_len,
            Key32& out_key);

// AES-256-GCM: key 32 byte, nonce 12 byte, tag 16 byte nối sau ciphertext.
bool aes256_gcm_encrypt(const std::uint8_t* key, const std::uint8_t* nonce,
                        const std::uint8_t* plaintext, std::size_t plaintext_len,
                        const std::uint8_t* aad, std::size_t aad_len, Bytes& out_ciphertext);

bool aes256_gcm_decrypt(const std::uint8_t* key, const std::uint8_t* nonce,
                        const std::uint8_t* ciphertext, std::size_t ciphertext_len,
                        const std::uint8_t* aad, std::size_t aad_len, Bytes& out_plaintext);

// Blob bọc khóa: nonce[12] || ciphertext[32] || tag[16] (60 byte).
bool wrap_key(const Key32& kek, const Key32& key, std::string_view aad, Bytes& out_blob);
bool unwrap_key(const Key32& kek, const Bytes& blob, std::string_view aad, Key32& out_key);

bool hmac_sha256(const std::uint8_t* key, std::size_t key_len, const std::uint8_t* data,
                 std::size_t data_len, Key32& out_mac);
bool hkdf_sha256(const std::uint8_t* ikm, std::size_t ikm_len, const std::uint8_t* salt,
                 std::size_t salt_len, const std::uint8_t* info, std::size_t info_len,
                 std::uint8_t* out, std::size_t out_len);
bool constant_time_equal(const std::uint8_t* a, const std::uint8_t* b, std::size_t len);

// X25519: khóa private/public 32 byte thô.
bool x25519_generate(Key32& out_priv, Key32& out_pub);
bool x25519_public_from_private(const Key32& priv, Key32& out_pub);
bool x25519_shared(const Key32& priv, const Key32& peer_pub, Key32& out_secret);
