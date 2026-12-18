#include "db.hpp"

// TODO(A): cài đặt SQLite wrapper, schema users/notes/shares, prepared statements.

bool db_open(Database&, const std::string&, std::string*) { return false; }
bool db_init_schema(Database&, std::string*) { return false; }
void db_close(Database& db) { db.handle = nullptr; }
