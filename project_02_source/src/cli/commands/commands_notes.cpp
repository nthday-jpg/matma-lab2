#include "cli/commands/handlers.hpp"

#include <json.hpp>

#include "cli/commands/api_client.hpp"
#include "cli/commands/cli_util.hpp"
#include "common/base64.hpp"
#include "common/dto.hpp"
#include "cli/commands/crypto_ops.hpp"
#include "cli/state.hpp"

#include <iostream>

namespace cli
{
int cmd_add(const Args& args, const std::string& server, std::string& err)
{
  if (args.positional.size() != 1)
  {
    err = "usage: noteapp add <file> [--id <id>]";
    return 1;
  }
  State state;
  if (!load_logged_in_state(state, err))
    return 1;

  const std::string note_id = args.has("id") ? args.get("id") : random_hex(16);
  if (!valid_hex_id(note_id))
  {
    err = "invalid note id (expected 32 lowercase hex characters)";
    return 1;
  }

  Bytes plaintext;
  if (!read_file(args.positional[0], plaintext, err))
    return 1;

  Key32 note_key{};
  if (!random_bytes(note_key.data(), note_key.size()))
  {
    zero_bytes(plaintext);
    err = "failed to generate note key";
    return 1;
  }

  Bytes nonce(NONCE_LEN);
  if (!random_bytes(nonce.data(), nonce.size()))
  {
    secure_zero(note_key.data(), note_key.size());
    zero_bytes(plaintext);
    err = "failed to generate nonce";
    return 1;
  }

  Bytes ciphertext;
  const std::string note_aad = note_id;
  const bool encrypted = aes256_gcm_encrypt(
      note_key.data(), nonce.data(), plaintext.empty() ? nullptr : plaintext.data(),
      plaintext.size(), reinterpret_cast<const std::uint8_t*>(note_aad.data()), note_aad.size(),
      ciphertext);
  zero_bytes(plaintext);
  if (!encrypted)
  {
    secure_zero(note_key.data(), note_key.size());
    zero_bytes(nonce);
    err = "failed to encrypt note";
    return 1;
  }

  std::string password;
  if (!read_password(password, err))
  {
    secure_zero(note_key.data(), note_key.size());
    zero_bytes(nonce);
    zero_bytes(ciphertext);
    return 1;
  }
  Key32 master{};
  const bool master_ok =
      unwrap_from_state(state, password, state.wrapped_master, kWrapMasterAad, master, err);
  zero_string(password);
  if (!master_ok)
  {
    secure_zero(note_key.data(), note_key.size());
    zero_bytes(nonce);
    zero_bytes(ciphertext);
    return 1;
  }

  Bytes wrapped_key;
  const std::string wrap_aad = std::string("noteapp:wrap:note:") + note_id;
  const bool wrapped = wrap_key(master, note_key, wrap_aad, wrapped_key);
  secure_zero(master.data(), master.size());
  secure_zero(note_key.data(), note_key.size());
  if (!wrapped)
  {
    zero_bytes(nonce);
    zero_bytes(ciphertext);
    err = "failed to wrap note key";
    return 1;
  }

  const nlohmann::json body = {
      {"id", note_id},
      {"nonce", base64_encode(nonce)},
      {"ciphertext", base64_encode(ciphertext)},
      {"aad", base64_encode(note_aad)},
      {"wrapped_key", base64_encode(wrapped_key)},
  };
  nlohmann::json out;
  const bool ok = api_post(server, "/api/notes", &state, body, out, err);

  zero_bytes(nonce);
  zero_bytes(ciphertext);
  zero_bytes(wrapped_key);
  if (!ok)
    return 1;

  std::cout << note_id << "\n";
  return 0;
}

int cmd_list(const Args& args, const std::string& server, std::string& err)
{
  if (!args.positional.empty())
  {
    err = "usage: noteapp list";
    return 1;
  }
  State state;
  if (!load_logged_in_state(state, err))
    return 1;

  nlohmann::json out;
  if (!api_get(server, "/api/notes", state, out, err))
    return 1;
  if (!out.is_array())
  {
    err = "server returned an invalid note list";
    return 1;
  }
  for (const auto& item : out)
  {
    if (!item.is_object() || !item.contains("id") || !item["id"].is_string() ||
        !item.contains("created_at") || !item["created_at"].is_number_integer())
      continue;
    const std::string id = item["id"].get<std::string>();
    const std::int64_t created = item["created_at"].get<std::int64_t>();
    std::cout << id << "  " << format_time(created) << "\n";
  }
  return 0;
}

int cmd_get(const Args& args, const std::string& server, std::string& err)
{
  if (args.positional.size() != 1 || !args.has("out") || args.get("out").empty())
  {
    err = "usage: noteapp get <id> --out <file>";
    return 1;
  }
  const std::string& note_id = args.positional[0];
  if (!valid_hex_id(note_id))
  {
    err = "invalid note id (expected 32 lowercase hex characters)";
    return 1;
  }
  State state;
  if (!load_logged_in_state(state, err))
    return 1;

  nlohmann::json out;
  if (!api_get(server, "/api/notes/" + note_id, state, out, err))
    return 1;

  std::string password;
  if (!read_password(password, err))
    return 1;
  Key32 master{};
  const bool master_ok =
      unwrap_from_state(state, password, state.wrapped_master, kWrapMasterAad, master, err);
  zero_string(password);
  if (!master_ok)
    return 1;

  Bytes plaintext;
  const bool decrypted = decrypt_note_json(out, note_id, master, plaintext, err);
  secure_zero(master.data(), master.size());
  if (!decrypted)
    return 1;

  const bool written = write_file(args.get("out"), plaintext, err);
  zero_bytes(plaintext);
  if (!written)
    return 1;

  std::cout << "saved " << args.get("out") << "\n";
  return 0;
}

int cmd_delete(const Args& args, const std::string& server, std::string& err)
{
  if (args.positional.size() != 1)
  {
    err = "usage: noteapp delete <id>";
    return 1;
  }
  const std::string& note_id = args.positional[0];
  if (!valid_hex_id(note_id))
  {
    err = "invalid note id (expected 32 lowercase hex characters)";
    return 1;
  }
  State state;
  if (!load_logged_in_state(state, err))
    return 1;

  if (!api_delete(server, "/api/notes/" + note_id, state, err))
    return 1;
  std::cout << "deleted " << note_id << "\n";
  return 0;
}
}  // namespace cli
