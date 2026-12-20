#include "crypto/crypto.hpp"

#include "common/dto.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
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


bool aes256_gcm_encrypt(const std::uint8_t* key, const std::uint8_t* nonce,
                        const std::uint8_t* plaintext, std::size_t plaintext_len,
                        const std::uint8_t* aad, std::size_t aad_len, Bytes& out_ciphertext)
{
  if (key == nullptr || nonce == nullptr)
    return false;
  if (plaintext == nullptr && plaintext_len > 0)
    return false;
  if (aad == nullptr && aad_len > 0)
    return false;
  if (plaintext_len > static_cast<std::size_t>(INT_MAX) ||
      aad_len > static_cast<std::size_t>(INT_MAX))
    return false;

  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (ctx == nullptr)
    return false;

  bool ok = false;
  Bytes result;
  do
  {
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
      break;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, nullptr) != 1)
      break;
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, nonce) != 1)
      break;

    int written = 0;
    if (aad_len > 0 &&
        EVP_EncryptUpdate(ctx, nullptr, &written, aad, static_cast<int>(aad_len)) != 1)
      break;

    result.resize(plaintext_len + GCM_TAG_LEN);
    int out_len = 0;
    if (plaintext_len > 0 &&
        EVP_EncryptUpdate(ctx, result.data(), &out_len, plaintext,
                          static_cast<int>(plaintext_len)) != 1)
      break;

    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx, result.data() + out_len, &final_len) != 1)
      break;
    const std::size_t cipher_len = static_cast<std::size_t>(out_len + final_len);

    std::array<std::uint8_t, GCM_TAG_LEN> tag{};
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, GCM_TAG_LEN, tag.data()) != 1)
      break;
    std::copy(tag.begin(), tag.end(), result.begin() + static_cast<std::ptrdiff_t>(cipher_len));
    result.resize(cipher_len + GCM_TAG_LEN);

    out_ciphertext = std::move(result);
    ok = true;
  } while (false);

  secure_zero(result.data(), result.size());
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}


bool aes256_gcm_decrypt(const std::uint8_t* key, const std::uint8_t* nonce,
                        const std::uint8_t* ciphertext, std::size_t ciphertext_len,
                        const std::uint8_t* aad, std::size_t aad_len, Bytes& out_plaintext)
{
  if (key == nullptr || nonce == nullptr || ciphertext == nullptr)
    return false;
  if (ciphertext_len < GCM_TAG_LEN || ciphertext_len > static_cast<std::size_t>(INT_MAX))
    return false;
  if (aad == nullptr && aad_len > 0)
    return false;
  if (aad_len > static_cast<std::size_t>(INT_MAX))
    return false;

  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (ctx == nullptr)
    return false;

  bool ok = false;
  Bytes result;
  do
  {
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
      break;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, nullptr) != 1)
      break;
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, nonce) != 1)
      break;

    int written = 0;
    if (aad_len > 0 &&
        EVP_DecryptUpdate(ctx, nullptr, &written, aad, static_cast<int>(aad_len)) != 1)
      break;

    const std::size_t body_len = ciphertext_len - GCM_TAG_LEN;
    result.resize(body_len);
    int out_len = 0;
    if (body_len > 0 &&
        EVP_DecryptUpdate(ctx, result.data(), &out_len, ciphertext,
                          static_cast<int>(body_len)) != 1)
      break;

    std::array<std::uint8_t, GCM_TAG_LEN> tag{};
    std::copy(ciphertext + body_len, ciphertext + ciphertext_len, tag.begin());
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, GCM_TAG_LEN, tag.data()) != 1)
      break;

    int final_len = 0;
    if (EVP_DecryptFinal_ex(ctx, result.data() + out_len, &final_len) != 1)
    {
      secure_zero(result.data(), result.size());
      break;
    }
    result.resize(static_cast<std::size_t>(out_len + final_len));

    out_plaintext = std::move(result);
    ok = true;
  } while (false);

  if (!ok)
    secure_zero(result.data(), result.size());
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}


bool wrap_key(const Key32& kek, const Key32& key, std::string_view aad, Bytes& out_blob)
{
  std::array<std::uint8_t, NONCE_LEN> nonce{};
  if (!random_bytes(nonce.data(), nonce.size()))
    return false;

  Bytes sealed;
  if (!aes256_gcm_encrypt(kek.data(), nonce.data(), key.data(), key.size(),
                          reinterpret_cast<const std::uint8_t*>(aad.data()), aad.size(), sealed))
    return false;

  Bytes blob;
  blob.reserve(NONCE_LEN + sealed.size());
  blob.insert(blob.end(), nonce.begin(), nonce.end());
  blob.insert(blob.end(), sealed.begin(), sealed.end());
  secure_zero(sealed.data(), sealed.size());
  out_blob = std::move(blob);
  return out_blob.size() == WRAPPED_KEY_LEN;
}


bool unwrap_key(const Key32& kek, const Bytes& blob, std::string_view aad, Key32& out_key)
{
  if (blob.size() != WRAPPED_KEY_LEN)
    return false;

  Bytes plain;
  const bool ok =
      aes256_gcm_decrypt(kek.data(), blob.data(), blob.data() + NONCE_LEN,
                         blob.size() - NONCE_LEN,
                         reinterpret_cast<const std::uint8_t*>(aad.data()), aad.size(), plain);
  if (!ok || plain.size() != out_key.size())
  {
    secure_zero(plain.data(), plain.size());
    return false;
  }
  std::copy(plain.begin(), plain.end(), out_key.begin());
  secure_zero(plain.data(), plain.size());
  return true;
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


bool hkdf_sha256(const std::uint8_t* ikm, std::size_t ikm_len, const std::uint8_t* salt,
                 std::size_t salt_len, const std::uint8_t* info, std::size_t info_len,
                 std::uint8_t* out, std::size_t out_len)
{
  if (ikm == nullptr || salt == nullptr || info == nullptr || out == nullptr)
    return false;
  if (out_len == 0)
    return true;
  if (out_len > 255 * 32)
    return false;
  if (ikm_len > static_cast<std::size_t>(INT_MAX) || salt_len > static_cast<std::size_t>(INT_MAX) ||
      info_len > static_cast<std::size_t>(INT_MAX))
    return false;

  // Extract: PRK = HMAC-SHA256(salt, IKM)
  Key32 prk{};
  if (!hmac_sha256(salt, salt_len, ikm, ikm_len, prk))
    return false;

  // Expand: T(i) = HMAC-SHA256(PRK, T(i-1) || info || i)
  Key32 prev{};
  std::size_t prev_len = 0;
  std::size_t produced = 0;
  std::uint8_t block_index = 1;
  bool ok = true;

  while (produced < out_len)
  {
    Bytes data;
    data.reserve(prev_len + info_len + 1);
    data.insert(data.end(), prev.begin(), prev.begin() + static_cast<std::ptrdiff_t>(prev_len));
    data.insert(data.end(), info, info + info_len);
    data.push_back(block_index);

    Key32 block{};
    if (!hmac_sha256(prk.data(), prk.size(), data.data(), data.size(), block))
    {
      ok = false;
      secure_zero(data.data(), data.size());
      break;
    }
    secure_zero(data.data(), data.size());

    const std::size_t take = (out_len - produced < block.size()) ? (out_len - produced) : block.size();
    std::copy(block.begin(), block.begin() + static_cast<std::ptrdiff_t>(take),
              out + produced);
    produced += take;
    prev = block;
    prev_len = block.size();
    secure_zero(block.data(), block.size());
    if (block_index == 255 && produced < out_len)
    {
      ok = false;
      break;
    }
    ++block_index;
  }

  secure_zero(prk.data(), prk.size());
  secure_zero(prev.data(), prev.size());
  if (!ok)
    secure_zero(out, out_len);
  return ok;
}


bool constant_time_equal(const std::uint8_t* a, const std::uint8_t* b, std::size_t len)
{
  if (len == 0)
    return true;
  if (a == nullptr || b == nullptr)
    return false;
  return CRYPTO_memcmp(a, b, len) == 0;
}


bool x25519_generate(Key32& out_priv, Key32& out_pub)
{
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
  if (ctx == nullptr)
    return false;

  EVP_PKEY* pkey = nullptr;
  std::size_t priv_len = out_priv.size();
  std::size_t pub_len = out_pub.size();
  bool ok = false;
  if (EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_keygen(ctx, &pkey) == 1 &&
      EVP_PKEY_get_raw_private_key(pkey, out_priv.data(), &priv_len) == 1 &&
      EVP_PKEY_get_raw_public_key(pkey, out_pub.data(), &pub_len) == 1 &&
      priv_len == out_priv.size() && pub_len == out_pub.size())
    ok = true;

  if (!ok)
  {
    secure_zero(out_priv.data(), out_priv.size());
    secure_zero(out_pub.data(), out_pub.size());
  }
  EVP_PKEY_free(pkey);
  EVP_PKEY_CTX_free(ctx);
  return ok;
}


bool x25519_public_from_private(const Key32& priv, Key32& out_pub)
{
  EVP_PKEY* pkey =
      EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), priv.size());
  if (pkey == nullptr)
    return false;

  std::size_t pub_len = out_pub.size();
  const bool ok = EVP_PKEY_get_raw_public_key(pkey, out_pub.data(), &pub_len) == 1 &&
                  pub_len == out_pub.size();
  if (!ok)
    secure_zero(out_pub.data(), out_pub.size());
  EVP_PKEY_free(pkey);
  return ok;
}


bool x25519_shared(const Key32& priv, const Key32& peer_pub, Key32& out_secret)
{
  EVP_PKEY* own =
      EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), priv.size());
  if (own == nullptr)
    return false;
  EVP_PKEY* peer =
      EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer_pub.data(), peer_pub.size());
  if (peer == nullptr)
  {
    EVP_PKEY_free(own);
    return false;
  }

  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(own, nullptr);
  bool ok = false;
  if (ctx != nullptr && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1)
  {
    std::size_t secret_len = out_secret.size();
    if (EVP_PKEY_derive(ctx, out_secret.data(), &secret_len) == 1 &&
        secret_len == out_secret.size())
      ok = true;
  }
  if (!ok)
    secure_zero(out_secret.data(), out_secret.size());

  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(peer);
  EVP_PKEY_free(own);
  return ok;
}
