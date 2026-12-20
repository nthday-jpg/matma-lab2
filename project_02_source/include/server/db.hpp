#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "common/dto.hpp"

struct sqlite3;

struct Database {
  sqlite3* handle = nullptr;

  // Mở SQLite (WAL, foreign_keys=ON, busy_timeout=5000) + tạo schema.
  bool open(const std::string& path, std::string* err = nullptr);
  bool init_schema(std::string* err = nullptr);
  void close();

  // users
  bool create_user(User& user, std::string* err = nullptr);
  bool find_user_by_username(const std::string& username, User& out);
  bool find_user_by_id(std::int64_t id, User& out);

  // notes
  bool create_note(const Note& note, std::string* err = nullptr);
  bool get_note(const std::string& id, Note& out);
  bool list_notes(std::int64_t owner_id, std::vector<Note>& out);
  bool delete_note(const std::string& id);

  // shares
  bool create_share(const Share& share, std::string* err = nullptr);
  bool get_share(const std::string& id, Share& out);
  // Kiểm tra recipient/revoked/expires/views và tăng views trong một transaction.
  // Trả false kèm err_code (E_NOT_FOUND / E_FORBIDDEN / E_EXPIRED) nếu bị từ chối.
  bool consume_share(const std::string& id, const std::string& recipient, std::int64_t now,
                     Share& out, std::string& err_code);
  bool revoke_share(const std::string& id);
  bool delete_expired_shares(std::int64_t cutoff);
};
