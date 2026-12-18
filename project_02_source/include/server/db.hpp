#pragma once

#include <string>

#include "common/dto.hpp"

struct sqlite3;

struct Database {
  sqlite3* handle = nullptr;
};

// Mở SQLite (WAL, foreign_keys=ON, busy_timeout=5000) + tạo schema users/notes/shares.
bool db_open(Database& db, const std::string& path, std::string* err = nullptr);
bool db_init_schema(Database& db, std::string* err = nullptr);
void db_close(Database& db);

// TODO(A): các hàm prepared statement cho users/notes/shares, ví dụ:
//   bool db_find_user_by_username(Database& db, const std::string& username, User& out);
//   bool db_create_note(Database& db, const Note& note, std::string* err);
//   std::vector<Note> db_list_notes(Database& db, std::int64_t owner_id);
//   ...
