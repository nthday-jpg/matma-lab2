#!/usr/bin/env bash
# Security-focused end-to-end tests for noteapp-server + noteapp CLI.
#
# Usage (from repo root):
#   bash project_02_test/integration/security_e2e.sh \
#     project_02_source/build/dev/noteapp-server \
#     project_02_source/build/dev/noteapp
#
# Or via CTest after building with tests enabled:
#   ctest --test-dir project_02_source/build/dev --output-on-failure

set -u

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd "$SCRIPT_DIR/../.." && pwd)
SERVER_BIN=${1:-"$ROOT_DIR/project_02_source/build/dev/noteapp-server"}
CLI_BIN=${2:-"$ROOT_DIR/project_02_source/build/dev/noteapp"}
PASS=password123
SECRET="TOP-SECRET-PLAINTEXT-$(date +%s)-$$"

if [[ ! -x "$SERVER_BIN" ]]; then
  echo "FAIL: server binary not found: $SERVER_BIN" >&2
  exit 1
fi
if [[ ! -x "$CLI_BIN" ]]; then
  echo "FAIL: CLI binary not found: $CLI_BIN" >&2
  exit 1
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/noteapp-security.XXXXXX")
PORT=$((20000 + RANDOM % 20000))
URL="http://127.0.0.1:$PORT"
DB="$TMP/test.db"
SERVER_PID=""
FAILURES=0

cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $1" >&2
  FAILURES=$((FAILURES + 1))
  if [[ -f "$TMP/out.log" ]]; then
    sed 's/^/  | /' "$TMP/out.log" >&2 || true
  fi
}

pass() {
  echo "ok: $1"
}

# CLI helpers with per-user state, server URL and password on stdin.
cli_a() { env NOTEAPP_SERVER="$URL" NOTEAPP_STATE="$TMP/a.json" "$CLI_BIN" "$@"; }
cli_b() { env NOTEAPP_SERVER="$URL" NOTEAPP_STATE="$TMP/b.json" "$CLI_BIN" "$@"; }
cli_c() { env NOTEAPP_SERVER="$URL" NOTEAPP_STATE="$TMP/c.json" "$CLI_BIN" "$@"; }

expect_ok() {
  local name=$1
  shift
  if "$@" >"$TMP/out.log" 2>&1; then pass "$name"; else fail "$name (expected success)"; fi
}

expect_fail() {
  local name=$1
  shift
  if "$@" >"$TMP/out.log" 2>&1; then fail "$name (expected failure)"; else pass "$name"; fi
}

expect_ok_pipe() {
  local name=$1
  local password=$2
  shift 2
  if printf '%s\n' "$password" | "$@" >"$TMP/out.log" 2>&1; then
    pass "$name"
  else
    fail "$name (expected success)"
  fi
}

expect_fail_pipe() {
  local name=$1
  local password=$2
  shift 2
  if printf '%s\n' "$password" | "$@" >"$TMP/out.log" 2>&1; then
    fail "$name (expected failure)"
  else
    pass "$name"
  fi
}

# ---------------------------------------------------------------------------
# Start isolated server with fresh database.
# ---------------------------------------------------------------------------
PEPPER="test-pepper-$(date +%s)-$$" \
JWT_SECRET="test-jwt-secret-0123456789abcdef0123456789abcdef-$$" \
NOTEAPP_BIND=127.0.0.1 \
NOTEAPP_PORT="$PORT" \
NOTEAPP_DB="$DB" \
NOTEAPP_PUBLIC_URL="$URL" \
"$SERVER_BIN" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 50); do
  if grep -q "listening" "$TMP/server.log" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
if ! kill -0 "$SERVER_PID" 2>/dev/null; then
  echo "FAIL: server did not start" >&2
  cat "$TMP/server.log" >&2 || true
  exit 1
fi

# ---------------------------------------------------------------------------
# Accounts and note setup.
# ---------------------------------------------------------------------------
expect_ok "register alice" cli_a register alice "$PASS"
expect_ok "register bob" cli_b register bob "$PASS"
expect_ok "register charlie" cli_c register charlie "$PASS"

expect_ok "login alice" cli_a login alice "$PASS"
expect_ok "login bob" cli_b login bob "$PASS"
expect_ok "login charlie" cli_c login charlie "$PASS"

printf '%s\n' "$SECRET" >"$TMP/note.txt"
if NOTE_ID=$(printf '%s\n' "$PASS" | cli_a add "$TMP/note.txt"); then
  if [[ "$NOTE_ID" =~ ^[0-9a-f]{32}$ ]]; then
    pass "add note returns 32-char hex id"
  else
    fail "add note returned invalid id: $NOTE_ID"
  fi
else
  fail "add note"
  NOTE_ID=""
fi
expect_ok_pipe "get own note with correct password" "$PASS" cli_a get "$NOTE_ID" --out "$TMP/out.txt"
if cmp -s "$TMP/note.txt" "$TMP/out.txt"; then
  pass "decrypted note matches original"
else
  fail "decrypted note does not match original"
fi

# ---------------------------------------------------------------------------
# Authentication / authorization.
# ---------------------------------------------------------------------------
expect_fail "login with wrong password is rejected" cli_a login alice wrong-password
expect_fail_pipe "bob cannot read alice's note" "$PASS" cli_b get "$NOTE_ID" --out "$TMP/steal.txt"
expect_fail "bob cannot delete alice's note" cli_b delete "$NOTE_ID"

# Tampered JWT must be rejected.
sed -E 's/("token"[[:space:]]*:[[:space:]]*")[^"]*"/\1tampered-token"/' \
  "$TMP/a.json" >"$TMP/a-tampered.json"
expect_fail "tampered JWT is rejected" \
  env NOTEAPP_SERVER="$URL" NOTEAPP_STATE="$TMP/a-tampered.json" "$CLI_BIN" list

# ---------------------------------------------------------------------------
# Share restrictions: recipient, max views, revoke, expiry.
# ---------------------------------------------------------------------------
if URL1=$(printf '%s\n' "$PASS" | cli_a share "$NOTE_ID" --to bob --ttl 10m --max-views 1); then
  pass "create one-view share"
else
  fail "create one-view share"
  URL1=""
fi
expect_ok_pipe "recipient can open share" "$PASS" cli_b open "$URL1" --out "$TMP/b1.txt"
expect_fail_pipe "share is rejected after max-views reached" "$PASS" cli_b open "$URL1" --out "$TMP/b2.txt"

if URL2=$(printf '%s\n' "$PASS" | cli_a share "$NOTE_ID" --to bob --ttl 10m); then
  pass "create share for wrong-recipient test"
else
  fail "create share for wrong-recipient test"
  URL2=""
fi
expect_fail_pipe "non-recipient cannot open share" "$PASS" cli_c open "$URL2" --out "$TMP/c1.txt"

if URL3=$(printf '%s\n' "$PASS" | cli_a share "$NOTE_ID" --to bob --ttl 10m); then
  SHARE_ID3=${URL3##*/}
  expect_ok "owner can revoke share" cli_a revoke "$SHARE_ID3"
  expect_fail_pipe "revoked share cannot be opened" "$PASS" cli_b open "$URL3" --out "$TMP/b3.txt"
else
  fail "create share for revoke test"
fi

if URL4=$(printf '%s\n' "$PASS" | cli_a share "$NOTE_ID" --to bob --ttl 1s); then
  sleep 2
  expect_fail_pipe "expired share cannot be opened" "$PASS" cli_b open "$URL4" --out "$TMP/b4.txt"
else
  fail "create share for expiry test"
fi

expect_fail_pipe "ttl of zero is rejected locally" "$PASS" \
  cli_a share "$NOTE_ID" --to bob --ttl 0s
expect_fail_pipe "invalid max-views is rejected locally" "$PASS" \
  cli_a share "$NOTE_ID" --to bob --ttl 10m --max-views 0

# ---------------------------------------------------------------------------
# At-rest confidentiality: plaintext must not appear in the SQLite files.
# ---------------------------------------------------------------------------
if grep -aq -- "$SECRET" "$TMP"/test.db* 2>/dev/null; then
  fail "plaintext note found in database files"
else
  pass "plaintext note is not stored in database files"
fi

# ---------------------------------------------------------------------------
# Summary.
# ---------------------------------------------------------------------------
if [[ "$FAILURES" -eq 0 ]]; then
  echo "security e2e tests: all checks passed"
  exit 0
fi
echo "security e2e tests: $FAILURES check(s) failed" >&2
exit 1
