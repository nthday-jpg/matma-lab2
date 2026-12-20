#include "api.hpp"

#include <httplib.h>
#include <json.hpp>

#include <cctype>
#include <cstdint>
#include <ctime>
#include <string>

#include "common/base64.hpp"
#include "crypto/crypto.hpp"

using json = nlohmann::json;

namespace
{
constexpr std::size_t NOTE_ID_LEN = 32;

std::int64_t now_seconds()
{
  return static_cast<std::int64_t>(std::time(nullptr));
}

void send_json(httplib::Response& res, int status, const json& body)
{
  res.status = status;
  res.set_content(body.dump(), "application/json");
}

void send_error(httplib::Response& res, int status, const char* code, const std::string& message)
{
  send_json(res, status, error_body(code, message));
}

bool parse_body(const httplib::Request& req, json& out)
{
  out = json::parse(req.body, nullptr, false);
  return !out.is_discarded() && out.is_object();
}

bool get_str(const json& body, const char* key, std::string& out)
{
  auto it = body.find(key);
  if (it == body.end() || !it->is_string())
    return false;
  out = it->get<std::string>();
  return true;
}

bool get_i64(const json& body, const char* key, std::int64_t& out)
{
  auto it = body.find(key);
  if (it == body.end() || !it->is_number_integer())
    return false;
  out = it->get<std::int64_t>();
  return true;
}

bool b64_valid(std::string_view text, std::size_t min_len, std::size_t max_len)
{
  Bytes raw;
  return base64_decode(text, raw) && raw.size() >= min_len && raw.size() <= max_len;
}

bool valid_username(const std::string& name)
{
  if (name.size() < 3 || name.size() > 32)
    return false;
  for (char c : name)
  {
    bool ok = std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '.' || c == '-';
    if (!ok)
      return false;
  }
  return true;
}

bool valid_password(const std::string& password)
{
  if (password.size() < 8 || password.size() > 128)
    return false;
  return password.find('\0') == std::string::npos;
}

bool valid_hex_id(const std::string& id)
{
  if (id.size() != NOTE_ID_LEN)
    return false;
  for (char c : id)
  {
    if (!std::isxdigit(static_cast<unsigned char>(c)))
      return false;
  }
  return true;
}

bool bearer_token(const httplib::Request& req, std::string& token)
{
  std::string header = req.get_header_value("Authorization");
  if (header.size() < 8)
    return false;

  std::string scheme = header.substr(0, 7);
  for (char& c : scheme)
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  if (scheme != "bearer ")
    return false;

  token = header.substr(7);
  return !token.empty();
}

struct AuthUser
{
  std::int64_t id = 0;
  std::string username;
};

bool authenticate(const httplib::Request& req, Database& db, const ServerConfig& cfg,
                  AuthUser& out)
{
  std::string token;
  if (!bearer_token(req, token))
    return false;

  JwtClaims claims;
  if (!verify_jwt(cfg, token, claims))
    return false;

  User user;
  if (!db.find_user_by_id(claims.user_id, user) || user.username != claims.username)
    return false;

  out.id = user.id;
  out.username = user.username;
  return true;
}

std::string join_url(const std::string& base, const std::string& path)
{
  if (!base.empty() && base.back() == '/')
    return base.substr(0, base.size() - 1) + path;
  return base + path;
}

}  // namespace


void register_routes(httplib::Server& server, Database& db, const ServerConfig& cfg)
{
  server.Post("/api/register",
              [&](const httplib::Request& req, httplib::Response& res)
              {
                json body;
                if (!parse_body(req, body))
                {
                  send_error(res, 400, E_BAD_REQUEST, "invalid json");
                  return;
                }

                User user;
                std::string password;
                if (!get_str(body, "username", user.username) ||
                    !get_str(body, "password", password) || !valid_username(user.username) ||
                    !valid_password(password))
                {
                  send_error(res, 400, E_BAD_REQUEST, "invalid username or password");
                  return;
                }
                if (!get_str(body, "salt_kek", user.salt_kek) ||
                    !get_str(body, "pubkey", user.pubkey) ||
                    !get_str(body, "wrapped_master", user.wrapped_master) ||
                    !get_str(body, "wrapped_priv", user.wrapped_priv) ||
                    !b64_valid(user.salt_kek, SALT_LEN, SALT_LEN) ||
                    !b64_valid(user.pubkey, PUBKEY_LEN, PUBKEY_LEN) ||
                    !b64_valid(user.wrapped_master, WRAPPED_KEY_LEN, WRAPPED_KEY_LEN) ||
                    !b64_valid(user.wrapped_priv, WRAPPED_KEY_LEN, WRAPPED_KEY_LEN))
                {
                  send_error(res, 400, E_BAD_REQUEST, "invalid account keys");
                  return;
                }

                Bytes salt_pw(SALT_LEN);
                if (!random_bytes(salt_pw.data(), salt_pw.size()))
                {
                  send_error(res, 500, E_BAD_REQUEST, "crypto failure");
                  return;
                }
                user.salt_pw = base64_encode(salt_pw);
                secure_zero(salt_pw.data(), salt_pw.size());
                user.pass_hash = hash_password(password, user.salt_pw, cfg.pepper);
                user.created_at = now_seconds();
                if (user.salt_pw.empty() || user.pass_hash.empty())
                {
                  send_error(res, 500, E_BAD_REQUEST, "crypto failure");
                  return;
                }

                std::string err;
                if (!db.create_user(user, &err))
                {
                  if (err == "conflict")
                    send_error(res, 409, E_CONFLICT, "username already exists");
                  else
                    send_error(res, 500, E_BAD_REQUEST, "database failure");
                  return;
                }

                send_json(res, 201, json{{"username", user.username}});
              });

  server.Post("/api/login",
              [&](const httplib::Request& req, httplib::Response& res)
              {
                json body;
                std::string username;
                std::string password;
                if (!parse_body(req, body) || !get_str(body, "username", username) ||
                    !get_str(body, "password", password))
                {
                  send_error(res, 400, E_BAD_REQUEST, "invalid json");
                  return;
                }

                User user;
                if (!db.find_user_by_username(username, user))
                {
                  send_error(res, 401, E_AUTH, "invalid credentials");
                  return;
                }

                std::string hash = hash_password(password, user.salt_pw, cfg.pepper);
                if (hash.empty() || !constant_time_equal(hash, user.pass_hash))
                {
                  send_error(res, 401, E_AUTH, "invalid credentials");
                  return;
                }

                std::int64_t now = now_seconds();
                JwtClaims claims;
                claims.user_id = user.id;
                claims.username = user.username;
                claims.issued_at = now;
                claims.expires_at = now + cfg.jwt_ttl_seconds;

                std::string token = sign_jwt(cfg, claims);
                if (token.empty())
                {
                  send_error(res, 500, E_BAD_REQUEST, "crypto failure");
                  return;
                }

                send_json(res, 200, json{{"token", token},
                                         {"salt_kek", user.salt_kek},
                                         {"wrapped_master", user.wrapped_master},
                                         {"wrapped_priv", user.wrapped_priv}});
              });

  server.Get("/api/me",
             [&](const httplib::Request& req, httplib::Response& res)
             {
               AuthUser auth;
               if (!authenticate(req, db, cfg, auth))
               {
                 send_error(res, 401, E_AUTH, "invalid token");
                 return;
               }

               User user;
               if (!db.find_user_by_id(auth.id, user))
               {
                 send_error(res, 401, E_AUTH, "invalid token");
                 return;
               }

               send_json(res, 200, json{{"username", user.username}, {"pubkey", user.pubkey}});
             });

  server.Get("/api/users/:name/pubkey",
             [&](const httplib::Request& req, httplib::Response& res)
             {
               AuthUser auth;
               if (!authenticate(req, db, cfg, auth))
               {
                 send_error(res, 401, E_AUTH, "invalid token");
                 return;
               }

               User user;
               if (!db.find_user_by_username(req.path_params.at("name"), user))
               {
                 send_error(res, 404, E_NOT_FOUND, "user not found");
                 return;
               }

               send_json(res, 200, json{{"pubkey", user.pubkey}});
             });

  server.Post("/api/notes",
              [&](const httplib::Request& req, httplib::Response& res)
              {
                AuthUser auth;
                if (!authenticate(req, db, cfg, auth))
                {
                  send_error(res, 401, E_AUTH, "invalid token");
                  return;
                }

                json body;
                Note note;
                if (!parse_body(req, body) || !get_str(body, "id", note.id) ||
                    !get_str(body, "nonce", note.nonce) ||
                    !get_str(body, "ciphertext", note.ciphertext) ||
                    !get_str(body, "aad", note.aad) ||
                    !get_str(body, "wrapped_key", note.wrapped_key) ||
                    !valid_hex_id(note.id) || !b64_valid(note.nonce, NONCE_LEN, NONCE_LEN) ||
                    !b64_valid(note.aad, 0, MAX_AAD_LEN) ||
                    !b64_valid(note.wrapped_key, WRAPPED_KEY_LEN, WRAPPED_KEY_LEN) ||
                    !b64_valid(note.ciphertext, GCM_TAG_LEN, MAX_CIPHERTEXT_LEN))
                {
                  send_error(res, 400, E_BAD_REQUEST, "invalid note");
                  return;
                }

                note.owner_id = auth.id;
                note.created_at = now_seconds();

                std::string err;
                if (!db.create_note(note, &err))
                {
                  if (err == "conflict")
                    send_error(res, 409, E_CONFLICT, "note id already exists");
                  else
                    send_error(res, 500, E_BAD_REQUEST, "database failure");
                  return;
                }

                send_json(res, 201, json{{"id", note.id}});
              });

  server.Get("/api/notes",
             [&](const httplib::Request& req, httplib::Response& res)
             {
               AuthUser auth;
               if (!authenticate(req, db, cfg, auth))
               {
                 send_error(res, 401, E_AUTH, "invalid token");
                 return;
               }

               std::vector<Note> notes;
               if (!db.list_notes(auth.id, notes))
               {
                 send_error(res, 500, E_BAD_REQUEST, "database failure");
                 return;
               }

               json out = json::array();
               for (const auto& note : notes)
                 out.push_back(json{{"id", note.id}, {"created_at", note.created_at}});
               send_json(res, 200, out);
             });

  server.Get("/api/notes/:id",
             [&](const httplib::Request& req, httplib::Response& res)
             {
               AuthUser auth;
               if (!authenticate(req, db, cfg, auth))
               {
                 send_error(res, 401, E_AUTH, "invalid token");
                 return;
               }

               Note note;
               if (!db.get_note(req.path_params.at("id"), note))
               {
                 send_error(res, 404, E_NOT_FOUND, "note not found");
                 return;
               }
               if (note.owner_id != auth.id)
               {
                 send_error(res, 403, E_FORBIDDEN, "not note owner");
                 return;
               }

               send_json(res, 200, json{{"id", note.id},
                                        {"nonce", note.nonce},
                                        {"ciphertext", note.ciphertext},
                                        {"aad", note.aad},
                                        {"wrapped_key", note.wrapped_key}});
             });

  server.Delete("/api/notes/:id",
                [&](const httplib::Request& req, httplib::Response& res)
                {
                  AuthUser auth;
                  if (!authenticate(req, db, cfg, auth))
                  {
                    send_error(res, 401, E_AUTH, "invalid token");
                    return;
                  }

                  Note note;
                  if (!db.get_note(req.path_params.at("id"), note))
                  {
                    send_error(res, 404, E_NOT_FOUND, "note not found");
                    return;
                  }
                  if (note.owner_id != auth.id)
                  {
                    send_error(res, 403, E_FORBIDDEN, "not note owner");
                    return;
                  }

                  if (!db.delete_note(note.id))
                  {
                    send_error(res, 500, E_BAD_REQUEST, "database failure");
                    return;
                  }
                  res.status = 204;
                });

  server.Post("/api/shares",
              [&](const httplib::Request& req, httplib::Response& res)
              {
                AuthUser auth;
                if (!authenticate(req, db, cfg, auth))
                {
                  send_error(res, 401, E_AUTH, "invalid token");
                  return;
                }

                json body;
                Share share;
                std::int64_t max_views = 1;
                if (!parse_body(req, body) || !get_str(body, "note_id", share.note_id) ||
                    !get_str(body, "recipient", share.recipient) ||
                    !get_str(body, "eph_pub", share.eph_pub) ||
                    !get_str(body, "nonce", share.nonce) ||
                    !get_str(body, "ciphertext", share.ciphertext) ||
                    !get_str(body, "aad", share.aad) ||
                    !get_i64(body, "expires_at", share.expires_at) ||
                    !b64_valid(share.eph_pub, PUBKEY_LEN, PUBKEY_LEN) ||
                    !b64_valid(share.nonce, NONCE_LEN, NONCE_LEN) ||
                    !b64_valid(share.aad, 0, MAX_AAD_LEN) ||
                    !b64_valid(share.ciphertext, GCM_TAG_LEN, MAX_CIPHERTEXT_LEN))
                {
                  send_error(res, 400, E_BAD_REQUEST, "invalid share");
                  return;
                }
                if (body.contains("max_views"))
                {
                  if (!get_i64(body, "max_views", max_views) || max_views < 1 || max_views > 1000)
                  {
                    send_error(res, 400, E_BAD_REQUEST, "invalid max_views");
                    return;
                  }
                }

                Note note;
                if (!db.get_note(share.note_id, note))
                {
                  send_error(res, 404, E_NOT_FOUND, "note not found");
                  return;
                }
                if (note.owner_id != auth.id)
                {
                  send_error(res, 403, E_FORBIDDEN, "not note owner");
                  return;
                }

                User recipient;
                if (!db.find_user_by_username(share.recipient, recipient))
                {
                  send_error(res, 404, E_NOT_FOUND, "recipient not found");
                  return;
                }

                if (share.expires_at <= now_seconds())
                {
                  send_error(res, 400, E_BAD_REQUEST, "expires_at must be in the future");
                  return;
                }

                share.id = random_hex(16);
                if (share.id.empty())
                {
                  send_error(res, 500, E_BAD_REQUEST, "crypto failure");
                  return;
                }
                share.sender_id = auth.id;
                share.max_views = max_views;
                share.views = 0;
                share.revoked = false;

                std::string err;
                if (!db.create_share(share, &err))
                {
                  send_error(res, 500, E_BAD_REQUEST, "database failure");
                  return;
                }

                std::string url = join_url(cfg.public_url, "/s/" + share.id);
                send_json(res, 201, json{{"id", share.id}, {"url", url}});
              });

  server.Get("/api/shares/:id",
             [&](const httplib::Request& req, httplib::Response& res)
             {
               AuthUser auth;
               if (!authenticate(req, db, cfg, auth))
               {
                 send_error(res, 401, E_AUTH, "invalid token");
                 return;
               }

               Share share;
               std::string err_code;
               if (!db.consume_share(req.path_params.at("id"), auth.username, now_seconds(), share,
                                     err_code))
               {
                 if (err_code == E_NOT_FOUND)
                   send_error(res, 404, E_NOT_FOUND, "share not found");
                 else if (err_code == E_EXPIRED)
                   send_error(res, 410, E_EXPIRED, "share expired");
                 else if (err_code == E_FORBIDDEN)
                   send_error(res, 403, E_FORBIDDEN, "share forbidden");
                 else
                   send_error(res, 500, E_BAD_REQUEST, "database failure");
                 return;
               }

               send_json(res, 200, json{{"note_id", share.note_id},
                                        {"eph_pub", share.eph_pub},
                                        {"nonce", share.nonce},
                                        {"ciphertext", share.ciphertext},
                                        {"aad", share.aad},
                                        {"expires_at", share.expires_at}});
             });

  server.Delete("/api/shares/:id",
                [&](const httplib::Request& req, httplib::Response& res)
                {
                  AuthUser auth;
                  if (!authenticate(req, db, cfg, auth))
                  {
                    send_error(res, 401, E_AUTH, "invalid token");
                    return;
                  }

                  Share share;
                  if (!db.get_share(req.path_params.at("id"), share))
                  {
                    send_error(res, 404, E_NOT_FOUND, "share not found");
                    return;
                  }
                  if (share.sender_id != auth.id)
                  {
                    send_error(res, 403, E_FORBIDDEN, "not share sender");
                    return;
                  }

                  if (!db.revoke_share(share.id))
                  {
                    send_error(res, 500, E_BAD_REQUEST, "database failure");
                    return;
                  }
                  res.status = 204;
                });
}
