#include "cli/commands/handlers.hpp"

#include <json.hpp>

#include "cli/commands/api_client.hpp"
#include "cli/commands/cli_util.hpp"
#include "common/base64.hpp"
#include "common/dto.hpp"
#include "cli/commands/crypto_ops.hpp"
#include "cli/state.hpp"

#include <algorithm>
#include <ctime>
#include <iostream>

namespace cli
{
int cmd_share(const Args& args, const std::string& server, std::string& err)
{
  if (args.positional.size() != 1 || !args.has("to") || args.get("to").empty() ||
      !args.has("ttl") || args.get("ttl").empty())
  {
    err = "usage: noteapp share <id> --to <user> --ttl <duration> [--max-views N]";
    return 1;
  }
  const std::string& note_id = args.positional[0];
  if (!valid_hex_id(note_id))
  {
    err = "invalid note id (expected 32 lowercase hex characters)";
    return 1;
  }
  const std::string& recipient = args.get("to");

  std::int64_t ttl_seconds = 0;
  if (!parse_ttl(args.get("ttl"), ttl_seconds, err))
    return 1;
  std::int64_t max_views = 1;
  if (args.has("max-views") && !parse_max_views(args.get("max-views"), max_views, err))
    return 1;

  State state;
  if (!load_logged_in_state(state, err))
    return 1;

  // Fetch and decrypt the note locally so we can re-encrypt it for the recipient.
  nlohmann::json note_out;
  if (!api_get(server, "/api/notes/" + note_id, state, note_out, err))
    return 1;

  std::string password;
  if (!read_password(password, err))
    return 1;
  Key32 master{};
  bool ok = unwrap_from_state(state, password, state.wrapped_master, kWrapMasterAad, master, err);
  zero_string(password);
  if (!ok)
    return 1;

  Bytes plaintext;
  ok = decrypt_note_json(note_out, note_id, master, plaintext, err);
  secure_zero(master.data(), master.size());
  if (!ok)
    return 1;

  // Recipient public key.
  nlohmann::json pub_out;
  if (!api_get(server, "/api/users/" + recipient + "/pubkey", state, pub_out, err))
  {
    zero_bytes(plaintext);
    return 1;
  }
  if (!pub_out.is_object() || !pub_out.contains("pubkey") || !pub_out["pubkey"].is_string())
  {
    zero_bytes(plaintext);
    err = "server returned an invalid recipient public key";
    return 1;
  }
  Bytes recipient_pub_bytes;
  if (!decode_exact(pub_out["pubkey"].get<std::string>(), PUBKEY_LEN, recipient_pub_bytes))
  {
    zero_bytes(plaintext);
    err = "recipient public key is malformed";
    return 1;
  }
  Key32 recipient_pub{};
  std::copy(recipient_pub_bytes.begin(), recipient_pub_bytes.end(), recipient_pub.begin());
  zero_bytes(recipient_pub_bytes);

  Key32 eph_priv{};
  Key32 eph_pub{};
  Key32 shared{};
  Key32 session_key{};
  Bytes nonce(NONCE_LEN);
  Bytes ciphertext;
  nlohmann::json share_out;
  bool success = false;

  if (!x25519_generate(eph_priv, eph_pub))
  {
    err = "failed to generate ephemeral X25519 keypair";
  }
  else if (!x25519_shared(eph_priv, recipient_pub, shared))
  {
    err = "failed to compute X25519 shared secret";
  }
  else if (!hkdf_sha256(shared.data(), shared.size(), eph_pub.data(), eph_pub.size(),
                        reinterpret_cast<const std::uint8_t*>(kShareHkdfInfo),
                        std::char_traits<char>::length(kShareHkdfInfo), session_key.data(),
                        session_key.size()))
  {
    err = "failed to derive share session key";
  }
  else if (!random_bytes(nonce.data(), nonce.size()))
  {
    err = "failed to generate share nonce";
  }
  else
  {
    const std::string share_aad = std::string("noteapp:share:") + note_id;
    if (!aes256_gcm_encrypt(session_key.data(), nonce.data(),
                            plaintext.empty() ? nullptr : plaintext.data(), plaintext.size(),
                            reinterpret_cast<const std::uint8_t*>(share_aad.data()),
                            share_aad.size(), ciphertext))
    {
      err = "failed to encrypt note for share";
    }
    else
    {
      const std::int64_t expires_at =
          static_cast<std::int64_t>(std::time(nullptr)) + ttl_seconds;
      const nlohmann::json body = {
          {"note_id", note_id},
          {"recipient", recipient},
          {"eph_pub", base64_encode(Bytes(eph_pub.begin(), eph_pub.end()))},
          {"nonce", base64_encode(nonce)},
          {"ciphertext", base64_encode(ciphertext)},
          {"aad", base64_encode(share_aad)},
          {"expires_at", expires_at},
          {"max_views", max_views},
      };
      if (api_post(server, "/api/shares", &state, body, share_out, err))
      {
        if (share_out.is_object() && share_out.contains("url") &&
            share_out["url"].is_string())
        {
          success = true;
        }
        else
        {
          err = "server returned an invalid share response";
        }
      }
    }
  }

  zero_bytes(plaintext);
  secure_zero(recipient_pub.data(), recipient_pub.size());
  secure_zero(eph_priv.data(), eph_priv.size());
  secure_zero(eph_pub.data(), eph_pub.size());
  secure_zero(shared.data(), shared.size());
  secure_zero(session_key.data(), session_key.size());
  zero_bytes(nonce);
  zero_bytes(ciphertext);
  if (!success)
    return 1;

  std::cout << share_out["url"].get<std::string>() << "\n";
  return 0;
}

int cmd_open(const Args& args, const std::string& server, std::string& err)
{
  if (args.positional.size() != 1 || !args.has("out") || args.get("out").empty())
  {
    err = "usage: noteapp open <url> --out <file>";
    return 1;
  }
  std::string share_id;
  if (!extract_share_id(args.positional[0], share_id, err))
    return 1;

  State state;
  if (!load_logged_in_state(state, err))
    return 1;

  nlohmann::json share_out;
  if (!api_get(server, "/api/shares/" + share_id, state, share_out, err))
    return 1;

  if (!share_out.is_object() || !share_out.contains("eph_pub") ||
      !share_out["eph_pub"].is_string() || !share_out.contains("nonce") ||
      !share_out["nonce"].is_string() || !share_out.contains("ciphertext") ||
      !share_out["ciphertext"].is_string() || !share_out.contains("aad") ||
      !share_out["aad"].is_string())
  {
    err = "server returned an invalid share response";
    return 1;
  }

  Bytes eph_pub_bytes;
  Bytes nonce;
  Bytes ciphertext;
  Bytes aad;
  if (!decode_exact(share_out["eph_pub"].get<std::string>(), PUBKEY_LEN, eph_pub_bytes) ||
      !decode_exact(share_out["nonce"].get<std::string>(), NONCE_LEN, nonce) ||
      !base64_decode(share_out["aad"].get<std::string>(), aad) || aad.size() > MAX_AAD_LEN ||
      !base64_decode(share_out["ciphertext"].get<std::string>(), ciphertext) ||
      ciphertext.size() < GCM_TAG_LEN || ciphertext.size() > MAX_CIPHERTEXT_LEN)
  {
    zero_bytes(eph_pub_bytes);
    zero_bytes(nonce);
    zero_bytes(aad);
    zero_bytes(ciphertext);
    err = "server returned malformed share data";
    return 1;
  }

  Key32 eph_pub{};
  std::copy(eph_pub_bytes.begin(), eph_pub_bytes.end(), eph_pub.begin());
  zero_bytes(eph_pub_bytes);

  std::string password;
  if (!read_password(password, err))
  {
    secure_zero(eph_pub.data(), eph_pub.size());
    zero_bytes(nonce);
    zero_bytes(aad);
    zero_bytes(ciphertext);
    return 1;
  }
  Key32 priv{};
  const bool priv_ok =
      unwrap_from_state(state, password, state.wrapped_priv, kWrapPrivAad, priv, err);
  zero_string(password);
  if (!priv_ok)
  {
    secure_zero(eph_pub.data(), eph_pub.size());
    zero_bytes(nonce);
    zero_bytes(aad);
    zero_bytes(ciphertext);
    return 1;
  }

  Key32 shared{};
  Key32 session_key{};
  Bytes plaintext;
  bool ok = x25519_shared(priv, eph_pub, shared);
  if (!ok)
    err = "failed to compute X25519 shared secret";
  else if (!hkdf_sha256(shared.data(), shared.size(), eph_pub.data(), eph_pub.size(),
                        reinterpret_cast<const std::uint8_t*>(kShareHkdfInfo),
                        std::char_traits<char>::length(kShareHkdfInfo), session_key.data(),
                        session_key.size()))
  {
    err = "failed to derive share session key";
    ok = false;
  }
  else if (!aes256_gcm_decrypt(session_key.data(), nonce.data(), ciphertext.data(),
                                ciphertext.size(), aad.empty() ? nullptr : aad.data(),
                                aad.size(), plaintext))
  {
    err = "share authentication/decryption failed";
    ok = false;
  }

  secure_zero(priv.data(), priv.size());
  secure_zero(eph_pub.data(), eph_pub.size());
  secure_zero(shared.data(), shared.size());
  secure_zero(session_key.data(), session_key.size());
  zero_bytes(nonce);
  zero_bytes(aad);
  zero_bytes(ciphertext);
  if (!ok)
  {
    zero_bytes(plaintext);
    return 1;
  }

  const bool written = write_file(args.get("out"), plaintext, err);
  zero_bytes(plaintext);
  if (!written)
    return 1;

  std::cout << "saved " << args.get("out") << "\n";
  return 0;
}

int cmd_revoke(const Args& args, const std::string& server, std::string& err)
{
  if (args.positional.size() != 1)
  {
    err = "usage: noteapp revoke <share_id>";
    return 1;
  }
  const std::string& share_id = args.positional[0];
  if (!valid_hex_id(share_id))
  {
    err = "invalid share id (expected 32 lowercase hex characters)";
    return 1;
  }
  State state;
  if (!load_logged_in_state(state, err))
    return 1;

  if (!api_delete(server, "/api/shares/" + share_id, state, err))
    return 1;
  std::cout << "revoked " << share_id << "\n";
  return 0;
}
}  // namespace cli
