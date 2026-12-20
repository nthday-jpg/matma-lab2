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
int cmd_register(const Args& args, const std::string& server, std::string& err)
{
  if (args.positional.size() != 1 && args.positional.size() != 2)
  {
    err = "usage: noteapp register <username> [password]";
    return 1;
  }
  const std::string& username = args.positional[0];

  std::string password;
  if (args.positional.size() == 2)
    password = args.positional[1];
  else if (!read_password(password, err))
    return 1;
  if (password.empty())
  {
    err = "password is empty";
    return 1;
  }

  Bytes salt(SALT_LEN);
  if (!random_bytes(salt.data(), salt.size()))
  {
    zero_string(password);
    err = "failed to generate random bytes";
    return 1;
  }
  const std::string salt_kek_b64 = base64_encode(salt);

  Key32 kek{};
  if (!scrypt(password, salt.data(), salt.size(), kek))
  {
    zero_bytes(salt);
    zero_string(password);
    err = "failed to derive key from password";
    return 1;
  }
  zero_bytes(salt);

  Key32 master{};
  Key32 priv{};
  Key32 pub{};
  Bytes wrapped_master;
  Bytes wrapped_priv;
  const bool ok = random_bytes(master.data(), master.size()) && x25519_generate(priv, pub) &&
                  wrap_key(kek, master, kWrapMasterAad, wrapped_master) &&
                  wrap_key(kek, priv, kWrapPrivAad, wrapped_priv);

  nlohmann::json out;
  bool request_ok = false;
  if (ok)
  {
    const nlohmann::json body = {
        {"username", username},
        {"password", password},
        {"salt_kek", salt_kek_b64},
        {"pubkey", base64_encode(Bytes(pub.begin(), pub.end()))},
        {"wrapped_master", base64_encode(wrapped_master)},
        {"wrapped_priv", base64_encode(wrapped_priv)},
    };
    request_ok = api_post(server, "/api/register", nullptr, body, out, err);
    if (!request_ok && err.empty())
      err = "registration failed";
  }
  else
  {
    err = "crypto failure while preparing account keys";
  }

  secure_zero(kek.data(), kek.size());
  secure_zero(master.data(), master.size());
  secure_zero(priv.data(), priv.size());
  secure_zero(pub.data(), pub.size());
  zero_bytes(wrapped_master);
  zero_bytes(wrapped_priv);
  zero_string(password);

  if (!request_ok)
    return 1;
  std::cout << "registered " << username << "\n";
  return 0;
}

int cmd_login(const Args& args, const std::string& server, std::string& err)
{
  if (args.positional.size() != 1 && args.positional.size() != 2)
  {
    err = "usage: noteapp login <username> [password]";
    return 1;
  }
  const std::string& username = args.positional[0];

  std::string password;
  if (args.positional.size() == 2)
    password = args.positional[1];
  else if (!read_password(password, err))
    return 1;
  if (password.empty())
  {
    err = "password is empty";
    return 1;
  }

  nlohmann::json out;
  const nlohmann::json body = {{"username", username}, {"password", password}};
  const bool ok = api_post(server, "/api/login", nullptr, body, out, err);
  zero_string(password);
  if (!ok)
    return 1;

  if (!out.is_object() || !out.contains("token") || !out["token"].is_string() ||
      !out.contains("salt_kek") || !out["salt_kek"].is_string() ||
      !out.contains("wrapped_master") || !out["wrapped_master"].is_string() ||
      !out.contains("wrapped_priv") || !out["wrapped_priv"].is_string())
  {
    err = "server returned an invalid login response";
    return 1;
  }

  State state;
  state.server_url = server;
  state.token = out["token"].get<std::string>();
  state.username = username;
  state.salt_kek = out["salt_kek"].get<std::string>();
  state.wrapped_master = out["wrapped_master"].get<std::string>();
  state.wrapped_priv = out["wrapped_priv"].get<std::string>();

  if (!save_state(default_state_path(), state))
  {
    err = "cannot save state file: " + default_state_path();
    return 1;
  }
  std::cout << "logged in as " << username << "\n";
  return 0;
}
}  // namespace cli
