#include "db.hpp"

#include <sqlite3.h>

namespace
{
struct Stmt
{
  sqlite3_stmt* s = nullptr;
  Stmt(sqlite3* db, const char* sql)
  {
    sqlite3_prepare_v2(db, sql, -1, &s, nullptr);
  }
  ~Stmt()
  {
    sqlite3_finalize(s);
  }
  bool ok() const
  {
    return s != nullptr;
  }
};

std::string col_text(sqlite3_stmt* s, int i)
{
  const unsigned char* p = sqlite3_column_text(s, i);
  return p ? reinterpret_cast<const char*>(p) : "";
}

bool bind_text(sqlite3_stmt* s, int i, const std::string& v)
{
  return sqlite3_bind_text(s, i, v.c_str(), static_cast<int>(v.size()), SQLITE_TRANSIENT) ==
         SQLITE_OK;
}

void set_err(std::string* err, std::string msg)
{
  if (err)
    *err = std::move(msg);
}

bool exec(Database& db, const char* sql)
{
  return sqlite3_exec(db.handle, sql, nullptr, nullptr, nullptr) == SQLITE_OK;
}

bool is_unique_violation(Database& db)
{
  int rc = sqlite3_extended_errcode(db.handle);
  return rc == SQLITE_CONSTRAINT_UNIQUE || rc == SQLITE_CONSTRAINT_PRIMARYKEY;
}

void read_user(sqlite3_stmt* s, User& u)
{
  u.id = sqlite3_column_int64(s, 0);
  u.username = col_text(s, 1);
  u.pass_hash = col_text(s, 2);
  u.salt_pw = col_text(s, 3);
  u.salt_kek = col_text(s, 4);
  u.pubkey = col_text(s, 5);
  u.wrapped_master = col_text(s, 6);
  u.wrapped_priv = col_text(s, 7);
  u.created_at = sqlite3_column_int64(s, 8);
}

void read_note(sqlite3_stmt* s, Note& n)
{
  n.id = col_text(s, 0);
  n.owner_id = sqlite3_column_int64(s, 1);
  n.nonce = col_text(s, 2);
  n.ciphertext = col_text(s, 3);
  n.aad = col_text(s, 4);
  n.wrapped_key = col_text(s, 5);
  n.created_at = sqlite3_column_int64(s, 6);
}

void read_share(sqlite3_stmt* s, Share& sh)
{
  sh.id = col_text(s, 0);
  sh.note_id = col_text(s, 1);
  sh.sender_id = sqlite3_column_int64(s, 2);
  sh.recipient = col_text(s, 3);
  sh.eph_pub = col_text(s, 4);
  sh.nonce = col_text(s, 5);
  sh.ciphertext = col_text(s, 6);
  sh.aad = col_text(s, 7);
  sh.expires_at = sqlite3_column_int64(s, 8);
  sh.max_views = sqlite3_column_int64(s, 9);
  sh.views = sqlite3_column_int64(s, 10);
  sh.revoked = sqlite3_column_int(s, 11) != 0;
}

constexpr const char* kUserCols =
    "id, username, pass_hash, salt_pw, salt_kek, pubkey, wrapped_master, wrapped_priv, created_at";
constexpr const char* kShareCols =
    "id, note_id, sender_id, recipient, eph_pub, nonce, ciphertext, aad, expires_at, max_views, "
    "views, revoked";

}  // namespace


bool Database::open(const std::string& path, std::string* err)
{
  if (sqlite3_open(path.c_str(), &handle) != SQLITE_OK)
  {
    set_err(err, handle ? sqlite3_errmsg(handle) : "open failed");
    close();
    return false;
  }
  sqlite3_busy_timeout(handle, 5000);
  if (!exec(*this, "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;"))
  {
    set_err(err, sqlite3_errmsg(handle));
    return false;
  }
  return init_schema(err);
}


bool Database::init_schema(std::string* err)
{
  const char* sql =
      "CREATE TABLE IF NOT EXISTS users ("
      "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
      "  username TEXT NOT NULL UNIQUE,"
      "  pass_hash TEXT NOT NULL,"
      "  salt_pw TEXT NOT NULL,"
      "  salt_kek TEXT NOT NULL,"
      "  pubkey TEXT NOT NULL,"
      "  wrapped_master TEXT NOT NULL,"
      "  wrapped_priv TEXT NOT NULL,"
      "  created_at INTEGER NOT NULL);"
      "CREATE TABLE IF NOT EXISTS notes ("
      "  id TEXT PRIMARY KEY,"
      "  owner_id INTEGER NOT NULL REFERENCES users(id),"
      "  nonce TEXT NOT NULL,"
      "  ciphertext TEXT NOT NULL,"
      "  aad TEXT NOT NULL,"
      "  wrapped_key TEXT NOT NULL,"
      "  created_at INTEGER NOT NULL);"
      "CREATE TABLE IF NOT EXISTS shares ("
      "  id TEXT PRIMARY KEY,"
      "  note_id TEXT NOT NULL REFERENCES notes(id) ON DELETE CASCADE,"
      "  sender_id INTEGER NOT NULL,"
      "  recipient TEXT NOT NULL,"
      "  eph_pub TEXT NOT NULL,"
      "  nonce TEXT NOT NULL,"
      "  ciphertext TEXT NOT NULL,"
      "  aad TEXT NOT NULL,"
      "  expires_at INTEGER NOT NULL,"
      "  max_views INTEGER NOT NULL DEFAULT 1,"
      "  views INTEGER NOT NULL DEFAULT 0,"
      "  revoked INTEGER NOT NULL DEFAULT 0);";
  if (!exec(*this, sql))
  {
    set_err(err, sqlite3_errmsg(handle));
    return false;
  }
  return true;
}


void Database::close()
{
  if (handle)
    sqlite3_close(handle);
  handle = nullptr;
}


bool Database::create_user(User& u, std::string* err)
{
  Stmt st(handle,
          "INSERT INTO users(username,pass_hash,salt_pw,salt_kek,pubkey,wrapped_master,"
          "wrapped_priv,created_at) VALUES(?,?,?,?,?,?,?,?)");
  if (!st.ok() || !bind_text(st.s, 1, u.username) || !bind_text(st.s, 2, u.pass_hash) ||
      !bind_text(st.s, 3, u.salt_pw) || !bind_text(st.s, 4, u.salt_kek) ||
      !bind_text(st.s, 5, u.pubkey) || !bind_text(st.s, 6, u.wrapped_master) ||
      !bind_text(st.s, 7, u.wrapped_priv) ||
      sqlite3_bind_int64(st.s, 8, u.created_at) != SQLITE_OK)
  {
    set_err(err, sqlite3_errmsg(handle));
    return false;
  }
  if (sqlite3_step(st.s) != SQLITE_DONE)
  {
    set_err(err, is_unique_violation(*this) ? "conflict" : sqlite3_errmsg(handle));
    return false;
  }
  u.id = sqlite3_last_insert_rowid(handle);
  return true;
}


bool Database::find_user_by_username(const std::string& username, User& out)
{
  std::string sql = std::string("SELECT ") + kUserCols + " FROM users WHERE username=?";
  Stmt st(handle, sql.c_str());
  if (!st.ok() || !bind_text(st.s, 1, username))
    return false;
  if (sqlite3_step(st.s) != SQLITE_ROW)
    return false;
  read_user(st.s, out);
  return true;
}


bool Database::find_user_by_id(std::int64_t id, User& out)
{
  std::string sql = std::string("SELECT ") + kUserCols + " FROM users WHERE id=?";
  Stmt st(handle, sql.c_str());
  if (!st.ok() || sqlite3_bind_int64(st.s, 1, id) != SQLITE_OK)
    return false;
  if (sqlite3_step(st.s) != SQLITE_ROW)
    return false;
  read_user(st.s, out);
  return true;
}


bool Database::create_note(const Note& n, std::string* err)
{
  Stmt st(handle,
          "INSERT INTO notes(id,owner_id,nonce,ciphertext,aad,wrapped_key,created_at) "
          "VALUES(?,?,?,?,?,?,?)");
  if (!st.ok() || !bind_text(st.s, 1, n.id) ||
      sqlite3_bind_int64(st.s, 2, n.owner_id) != SQLITE_OK || !bind_text(st.s, 3, n.nonce) ||
      !bind_text(st.s, 4, n.ciphertext) || !bind_text(st.s, 5, n.aad) ||
      !bind_text(st.s, 6, n.wrapped_key) ||
      sqlite3_bind_int64(st.s, 7, n.created_at) != SQLITE_OK)
  {
    set_err(err, sqlite3_errmsg(handle));
    return false;
  }
  if (sqlite3_step(st.s) != SQLITE_DONE)
  {
    set_err(err, is_unique_violation(*this) ? "conflict" : sqlite3_errmsg(handle));
    return false;
  }
  return true;
}


bool Database::get_note(const std::string& id, Note& out)
{
  Stmt st(handle,
          "SELECT id,owner_id,nonce,ciphertext,aad,wrapped_key,created_at "
          "FROM notes WHERE id=?");
  if (!st.ok() || !bind_text(st.s, 1, id))
    return false;
  if (sqlite3_step(st.s) != SQLITE_ROW)
    return false;
  read_note(st.s, out);
  return true;
}


bool Database::list_notes(std::int64_t owner_id, std::vector<Note>& out)
{
  out.clear();
  Stmt st(handle,
          "SELECT id,owner_id,nonce,ciphertext,aad,wrapped_key,created_at "
          "FROM notes WHERE owner_id=? ORDER BY created_at DESC, id ASC");
  if (!st.ok() || sqlite3_bind_int64(st.s, 1, owner_id) != SQLITE_OK)
    return false;
  while (sqlite3_step(st.s) == SQLITE_ROW)
  {
    Note n;
    read_note(st.s, n);
    out.push_back(std::move(n));
  }
  return true;
}


bool Database::delete_note(const std::string& id)
{
  Stmt st(handle, "DELETE FROM notes WHERE id=?");
  if (!st.ok() || !bind_text(st.s, 1, id))
    return false;
  return sqlite3_step(st.s) == SQLITE_DONE && sqlite3_changes(handle) > 0;
}


bool Database::create_share(const Share& sh, std::string* err)
{
  Stmt st(handle,
          "INSERT INTO shares(id,note_id,sender_id,recipient,eph_pub,nonce,ciphertext,aad,"
          "expires_at,max_views,views,revoked) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)");
  if (!st.ok() || !bind_text(st.s, 1, sh.id) || !bind_text(st.s, 2, sh.note_id) ||
      sqlite3_bind_int64(st.s, 3, sh.sender_id) != SQLITE_OK ||
      !bind_text(st.s, 4, sh.recipient) || !bind_text(st.s, 5, sh.eph_pub) ||
      !bind_text(st.s, 6, sh.nonce) || !bind_text(st.s, 7, sh.ciphertext) ||
      !bind_text(st.s, 8, sh.aad) || sqlite3_bind_int64(st.s, 9, sh.expires_at) != SQLITE_OK ||
      sqlite3_bind_int64(st.s, 10, sh.max_views) != SQLITE_OK ||
      sqlite3_bind_int64(st.s, 11, sh.views) != SQLITE_OK ||
      sqlite3_bind_int(st.s, 12, sh.revoked ? 1 : 0) != SQLITE_OK)
  {
    set_err(err, sqlite3_errmsg(handle));
    return false;
  }
  if (sqlite3_step(st.s) != SQLITE_DONE)
  {
    set_err(err, sqlite3_errmsg(handle));
    return false;
  }
  return true;
}


bool Database::get_share(const std::string& id, Share& out)
{
  std::string sql = std::string("SELECT ") + kShareCols + " FROM shares WHERE id=?";
  Stmt st(handle, sql.c_str());
  if (!st.ok() || !bind_text(st.s, 1, id))
    return false;
  if (sqlite3_step(st.s) != SQLITE_ROW)
    return false;
  read_share(st.s, out);
  return true;
}


bool Database::consume_share(const std::string& id, const std::string& recipient,
                             std::int64_t now, Share& out, std::string& err_code)
{
  if (!exec(*this, "BEGIN IMMEDIATE"))
    return false;

  auto fail = [&](const char* code)
  {
    exec(*this, "ROLLBACK");
    err_code = code;
    return false;
  };

  if (!get_share(id, out))
    return fail(E_NOT_FOUND);
  if (out.recipient != recipient || out.revoked)
    return fail(E_FORBIDDEN);
  if (now >= out.expires_at)
    return fail(E_EXPIRED);
  if (out.views >= out.max_views)
    return fail(E_FORBIDDEN);

  Stmt st(handle, "UPDATE shares SET views = views + 1 WHERE id = ?");
  if (!st.ok() || !bind_text(st.s, 1, id) || sqlite3_step(st.s) != SQLITE_DONE ||
      !exec(*this, "COMMIT"))
  {
    exec(*this, "ROLLBACK");
    return false;
  }
  out.views += 1;
  return true;
}


bool Database::revoke_share(const std::string& id)
{
  Stmt st(handle, "UPDATE shares SET revoked = 1 WHERE id = ?");
  if (!st.ok() || !bind_text(st.s, 1, id))
    return false;
  return sqlite3_step(st.s) == SQLITE_DONE && sqlite3_changes(handle) > 0;
}


bool Database::delete_expired_shares(std::int64_t cutoff)
{
  Stmt st(handle, "DELETE FROM shares WHERE expires_at <= ?");
  if (!st.ok() || sqlite3_bind_int64(st.s, 1, cutoff) != SQLITE_OK)
    return false;
  return sqlite3_step(st.s) == SQLITE_DONE;
}
