#include "cli/commands/crypto_ops.hpp"

#include "cli/commands/cli_util.hpp"
#include "common/base64.hpp"
#include "common/dto.hpp"

namespace cli
{
bool derive_kek(const State& state, const std::string& password, Key32& out_kek,
                std::string& err)
{
  Bytes salt;
  if (!decode_exact(state.salt_kek, SALT_LEN, salt))
  {
    err = "state file has invalid salt_kek";
    return false;
  }
  const bool ok = scrypt(password, salt.data(), salt.size(), out_kek);
  zero_bytes(salt);
  if (!ok)
  {
    err = "failed to derive key from password";
    return false;
  }
  return true;
}

bool unwrap_from_state(const State& state, const std::string& password,
                       const std::string& wrapped_b64, std::string_view aad, Key32& out_key,
                       std::string& err)
{
  Bytes wrapped;
  if (!decode_exact(wrapped_b64, WRAPPED_KEY_LEN, wrapped))
  {
    err = "state file has invalid wrapped key";
    return false;
  }
  Key32 kek{};
  if (!derive_kek(state, password, kek, err))
  {
    zero_bytes(wrapped);
    return false;
  }
  const bool ok = unwrap_key(kek, wrapped, aad, out_key);
  secure_zero(kek.data(), kek.size());
  zero_bytes(wrapped);
  if (!ok)
  {
    err = "cannot unlock key (wrong password or corrupted state)";
    return false;
  }
  return true;
}

bool decrypt_note_json(const nlohmann::json& body, const std::string& note_id, const Key32& master,
                       Bytes& out_plaintext, std::string& err)
{
  if (!body.is_object() || !body.contains("nonce") || !body["nonce"].is_string() ||
      !body.contains("ciphertext") || !body["ciphertext"].is_string() ||
      !body.contains("aad") || !body["aad"].is_string() || !body.contains("wrapped_key") ||
      !body["wrapped_key"].is_string())
  {
    err = "server response is missing note fields";
    return false;
  }
  const std::string nonce_b64 = body["nonce"].get<std::string>();
  const std::string ciphertext_b64 = body["ciphertext"].get<std::string>();
  const std::string aad_b64 = body["aad"].get<std::string>();
  const std::string wrapped_key_b64 = body["wrapped_key"].get<std::string>();

  Bytes nonce;
  Bytes ciphertext;
  Bytes aad;
  Bytes wrapped_key;
  if (!decode_exact(nonce_b64, NONCE_LEN, nonce) ||
      !decode_exact(wrapped_key_b64, WRAPPED_KEY_LEN, wrapped_key) ||
      !base64_decode(aad_b64, aad) || aad.size() > MAX_AAD_LEN ||
      !base64_decode(ciphertext_b64, ciphertext) || ciphertext.size() < GCM_TAG_LEN ||
      ciphertext.size() > MAX_CIPHERTEXT_LEN)
  {
    err = "server returned malformed note data";
    return false;
  }

  const std::string wrap_aad = std::string("noteapp:wrap:note:") + note_id;
  Key32 note_key{};
  const bool unwrapped = unwrap_key(master, wrapped_key, wrap_aad, note_key);
  zero_bytes(wrapped_key);
  if (!unwrapped)
  {
    err = "cannot unwrap note key";
    zero_bytes(nonce);
    zero_bytes(ciphertext);
    zero_bytes(aad);
    return false;
  }

  const bool decrypted =
      aes256_gcm_decrypt(note_key.data(), nonce.data(), ciphertext.data(), ciphertext.size(),
                         aad.empty() ? nullptr : aad.data(), aad.size(), out_plaintext);
  secure_zero(note_key.data(), note_key.size());
  zero_bytes(nonce);
  zero_bytes(ciphertext);
  zero_bytes(aad);
  if (!decrypted)
  {
    err = "note authentication/decryption failed";
    return false;
  }
  return true;
}
}  // namespace cli
