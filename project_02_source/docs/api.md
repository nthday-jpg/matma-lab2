# Contract

Tài liệu này là hợp đồng dùng chung giữa **A (server/DB/auth)** và **B (crypto/CLI)**.
Mọi thay đổi ảnh hưởng tới field, format hay thứ tự kiểm tra phải cập nhật file này trước.

## 1. Quy ước chung

- Mọi body là JSON UTF-8 (`Content-Type: application/json`). Response thành công không có body thì trả `204` rỗng.
- Trường nhị phân mã hóa **base64url không padding** (RFC 4648 §5, bảng chữ `A-Z a-z 0-9 - _`).
  - Server/client **từ chối** chuỗi có `=`, khoảng trắng, ký tự ngoài bảng chữ hoặc độ dài decode không khớp ràng buộc bên dưới.
  - Encode phải chuẩn tắc (canonical): các bit thừa cuối phải bằng 0; decode không chuẩn tắc coi là `E_BAD_REQUEST`.
- Thời gian (`created_at`, `expires_at`, `iat`, `exp`) là **số nguyên Unix epoch seconds UTC**.
- Sai JSON / thiếu trường / sai kiểu / sai độ dài / giá trị ngoài miền → `400 E_BAD_REQUEST`.
- Lỗi trả `{"error": {"code": "E_...", "message": "..."}}` với HTTP status tương ứng.

### 1.1. Kích thước & định dạng trường

| Trường | Ràng buộc |
|---|---|
| `username` | 3–32 ký tự, chỉ `[A-Za-z0-9_.-]`, phân biệt hoa thường, không đổi sau khi đăng ký |
| `password` | 8–128 byte UTF-8, không chứa NUL |
| `salt_kek`, `salt_pw` | base64url của đúng **16 byte** (22 ký tự) |
| `pubkey`, `eph_pub` | base64url của đúng **32 byte** X25519 public key (43 ký tự) |
| `nonce` | base64url của đúng **12 byte** (16 ký tự) |
| `aad` | base64url của AAD bytes; tối đa 512 byte sau decode |
| `ciphertext` | base64url; sau decode tối thiểu 16 byte (GCM tag) và tối đa **10 MiB** cho note/share |
| `wrapped_master`, `wrapped_priv`, `wrapped_key` | base64url của đúng **60 byte** (`nonce 12 || ciphertext 32 || tag 16`, xem §1.5) |
| `id` của note | base64url của đúng **16 byte** ngẫu nhiên client sinh (22 ký tự) |
| `id` của share | base64url của đúng **16 byte** ngẫu nhiên **server sinh** (22 ký tự) |
| `max_views` | số nguyên `1..1000`; bỏ trống khi `POST /api/shares` thì mặc định **1** |
| `views` | server quản lý, bắt đầu từ 0 |

### 1.2. Mã lỗi

| Code | HTTP | Khi nào |
|---|---|---|
| `E_BAD_REQUEST` | 400 | JSON sai, thiếu trường, base64url/độ dài/giá trị không hợp lệ |
| `E_AUTH` | 401 | Sai mật khẩu / thiếu hoặc sai JWT / JWT hết hạn / sai scheme `Authorization` |
| `E_FORBIDDEN` | 403 | Không phải chủ note, không đúng recipient, đã revoke, hết lượt xem |
| `E_NOT_FOUND` | 404 | Không tồn tại user/note/share (hoặc route không tồn tại) |
| `E_CONFLICT` | 409 | Username đã tồn tại, `note_id` đã tồn tại |
| `E_EXPIRED` | 410 | Share quá `expires_at` |

### 1.3. JWT & xác thực

- Thuật toán **HS256** (HMAC-SHA256). Header cố định `{"alg":"HS256","typ":"JWT"}`.
- Payload: `{"sub":"<username>","uid":<user_id>,"iat":<now>,"exp":<now+ttl>}`.
- Token = `base64url(header) . base64url(payload) . base64url(sig)` (không padding).
  Chữ ký tính trên đúng chuỗi `base64url(header) + "." + base64url(payload)`.
- `Authorization: Bearer <token>` (scheme so sánh không phân biệt hoa thường).
  Thiếu token, sai chữ ký, sai `alg`/`typ`, hết hạn (`exp <= now`), `sub` không còn trong DB → `401 E_AUTH`.
- `iat`/`exp` là Unix epoch seconds. `uid` là khóa nội bộ của bảng `users` (không trả ra API).

### 1.4. Mật khẩu, scrypt và KEK

- Tham số scrypt cố định cho cả hai chỗ: **N = 2^15 = 32768, r = 8, p = 1, dkLen = 32**, `maxmem = 64 MiB`.
- **Password hash (server):** `pass_hash = base64url(scrypt(password_utf8 || pepper_utf8, salt_pw, ...))`.
  - `salt_pw` 16 byte do server sinh ngẫu nhiên lúc register.
  - So sánh `pass_hash` theo kiểu constant-time.
- **KEK (client):** `KEK = scrypt(password_utf8, salt_kek, ...)` — **không** trộn pepper.
  - `salt_kek` 16 byte do client sinh ngẫu nhiên lúc register, server chỉ lưu và trả lại khi login.
- Pepper và JWT secret chỉ nằm ở biến môi trường server, không nằm trong DB hay log.

### 1.5. AES-256-GCM, khóa bọc và AAD

- AES-256-GCM, nonce **12 byte** ngẫu nhiên mới cho mỗi lần mã hóa, tag **16 byte** nối sau ciphertext.
- AAD (UTF-8 bytes) cố định theo ngữ cảnh:

| Dữ liệu | AAD |
|---|---|
| Nội dung note | `note_id` (chuỗi id dạng base64url, đúng như README) |
| Nội dung share | `"noteapp:share:" + note_id` |
| `wrapped_master` | `"noteapp:wrap:master"` |
| `wrapped_priv` | `"noteapp:wrap:priv"` |
| `wrapped_key` | `"noteapp:wrap:note:" + note_id` |

- Với note/share, field `aad` gửi lên server là `base64url(UTF-8 của AAD ở bảng trên)`; server lưu nguyên và trả lại khi đọc.
- Với khóa đã bọc (`wrapped_master`, `wrapped_priv`, `wrapped_key`): một chuỗi base64url của blob
  `nonce[12] || ciphertext[32] || tag[16]` (tổng 60 byte), plaintext là khóa 32 byte.
- Khóa master, private key X25519, note key, session key đều là **32 byte**.
- Hủy (zero hóa) mọi khóa/plaintext tạm sau khi dùng xong.

### 1.6. Khóa phiên cho share (X25519 + HKDF)

> Lưu ý: `share_id` do server sinh **sau** khi client mã hóa nên không thể dùng làm salt HKDF.
> Chốt: dùng `eph_pub` làm salt.

- Client tạo cặp X25519 tạm `(eph_priv, eph_pub)` cho mỗi share.
- `shared = X25519(eph_priv, recipient_pub)` (32 byte).
- `session_key = HKDF-SHA256(ikm = shared, salt = eph_pub (32 byte thô), info = "noteapp:share:v1", L = 32)`.
- Recipient: `shared = X25519(recipient_priv, eph_pub)`, cùng công thức HKDF với `salt = eph_pub`.
- Zero hóa `shared`, `eph_priv`, `session_key` ngay sau khi dùng.

## 2. Endpoint

| Method | Path | Auth | Request | Response |
|---|---|---|---|---|
| POST | `/api/register` | – | `username, password, salt_kek, pubkey, wrapped_master, wrapped_priv` | `201 {username}` |
| POST | `/api/login` | – | `username, password` | `200 {token, salt_kek, wrapped_master, wrapped_priv}` |
| GET | `/api/me` | Bearer | – | `200 {username, pubkey}` |
| GET | `/api/users/{name}/pubkey` | Bearer | – | `200 {pubkey}` |
| POST | `/api/notes` | Bearer | `id, nonce, ciphertext, aad, wrapped_key` | `201 {id}` |
| GET | `/api/notes` | Bearer | – | `200 [{id, created_at}]` |
| GET | `/api/notes/{id}` | Bearer | – | `200 {id, nonce, ciphertext, aad, wrapped_key}` |
| DELETE | `/api/notes/{id}` | Bearer | – | `204` |
| POST | `/api/shares` | Bearer | `note_id, recipient, eph_pub, nonce, ciphertext, aad, expires_at, max_views?` | `201 {id, url}` |
| GET | `/api/shares/{id}` | Bearer | – | `200 {note_id, eph_pub, nonce, ciphertext, aad, expires_at}` |
| DELETE | `/api/shares/{id}` | Bearer | – | `204` |

### 2.1. Chi tiết từng endpoint

- **`POST /api/register`**
  - Validate toàn bộ trường theo §1.1. `sent_at`/`created_at` do server tự gán `now`.
  - Server sinh `salt_pw` 16 byte, tính `pass_hash`, lưu user. `username` trùng → `409 E_CONFLICT`.
  - Trả `201 {"username":"..."}`.

- **`POST /api/login`**
  - Sai username hoặc sai password đều trả `401 E_AUTH` với cùng message (không lộ username tồn tại hay không).
  - Thành công trả `{token, salt_kek, wrapped_master, wrapped_priv}`; không trả `pubkey`, `pass_hash`, `salt_pw`.

- **`GET /api/me`** → `{username, pubkey}` của user trong JWT.

- **`GET /api/users/{name}/pubkey`** → `{pubkey}`; username không tồn tại → `404 E_NOT_FOUND`.
  - Dùng để lấy public key người nhận trước khi tạo share.

- **`POST /api/notes`**
  - `id` do client sinh; trùng với bất kỳ note nào đã có → `409 E_CONFLICT`.
  - Server gán `owner_id = uid`, `created_at = now`, lưu nguyên các trường mã hóa.
  - Trả `201 {"id":"..."}`.

- **`GET /api/notes`**
  - Chỉ trả note của user trong JWT; không trả nội dung.
  - Sắp xếp `created_at DESC, id ASC`. Trả `[]` nếu chưa có.

- **`GET /api/notes/{id}`**
  - Không tồn tại → `404 E_NOT_FOUND`; tồn tại nhưng không phải chủ → `403 E_FORBIDDEN`.

- **`DELETE /api/notes/{id}`**
  - Không tồn tại → `404`; không phải chủ → `403`.
  - Xóa note và toàn bộ share liên quan trong cùng transaction (cascade). Trả `204` body rỗng.

- **`POST /api/shares`**
  - Kiểm tra note `note_id`: không tồn tại → `404`; không phải chủ → `403`.
  - `recipient` phải tồn tại trong `users` → nếu không `404 E_NOT_FOUND`.
  - `expires_at > now` tại thời điểm tạo, nếu không → `400 E_BAD_REQUEST`.
  - Server sinh `id` 16 byte ngẫu nhiên, gán `sender_id = uid`, `views = 0`, `revoked = 0`.
  - `url = <NOTEAPP_PUBLIC_URL>/s/<id>` (mặc định `http://127.0.0.1:<port>`).
  - Trả `201 {"id":"...","url":"..."}`.

- **`GET /api/shares/{id}`** — kiểm tra **theo đúng thứ tự** (trong một transaction ghi):
  1. JWT hợp lệ (đã qua middleware) → `401 E_AUTH`.
  2. Share tồn tại → không có `404 E_NOT_FOUND`.
  3. Người gọi đúng là `recipient` → sai `403 E_FORBIDDEN`.
  4. `revoked == 0` → đã revoke `403 E_FORBIDDEN`.
  5. `now < expires_at` → hết hạn `410 E_EXPIRED`.
  6. `views < max_views` → hết lượt `403 E_FORBIDDEN`.
  7. Tăng `views = views + 1` rồi trả `{note_id, eph_pub, nonce, ciphertext, aad, expires_at}`.
  - Lưu ý: lỗi ở bước 3–6 **không** tăng `views`.

- **`DELETE /api/shares/{id}`** (revoke)
  - Chỉ `sender_id` (chủ note) được revoke → người khác `403 E_FORBIDDEN`; không tồn tại `404`.
  - Đặt `revoked = 1`; gọi lại nhiều lần vẫn `204` (idempotent). Không xóa row ngay.

### 2.2. URL tạm thời & CLI `open`

- `/s/<share_id>` là URL hiển thị cho người dùng; CLI `open <url> --out <file>` **trích `share_id`** từ path rồi gọi `GET /api/shares/{share_id}` với JWT trong state.
- Server không bắt buộc phục vụ nội dung tại `GET /s/<share_id>` (có thể trả `404` hoặc text hướng dẫn dùng CLI); endpoint API ở §2 là nguồn dữ liệu duy nhất.

### 2.3. Thread dọn dẹp

- Thread nền chạy mỗi 60 giây, xóa các share có `expires_at <= now - 300` (giữ ân hạn 5 phút để `GET` vẫn trả `E_EXPIRED` thay vì `E_NOT_FOUND` do race).
- Xóa share theo `id`, không đụng note.

## 3. Cấu hình server

| Biến môi trường | Bắt buộc | Mặc định | Ý nghĩa |
|---|---|---|---|
| `PEPPER` | Có | – | Pepper cho scrypt password hash; thiếu/rỗng → server thoát lỗi |
| `JWT_SECRET` | Có | – | Khóa HS256; phải ≥ 32 byte; thiếu/ngắn → server thoát lỗi |
| `NOTEAPP_BIND` | Không | `127.0.0.1` | Địa chỉ bind |
| `NOTEAPP_PORT` | Không | `8080` | Cổng lắng nghe |
| `NOTEAPP_DB` | Không | `noteapp.db` | Đường dẫn file SQLite |
| `NOTEAPP_JWT_TTL` | Không | `86400` | Thời hạn JWT (giây) |
| `NOTEAPP_PUBLIC_URL` | Không | `http://127.0.0.1:<port>` | Prefix URL share |

- SQLite: bật `WAL`, `PRAGMA foreign_keys = ON`, `busy_timeout = 5000`; mọi thao tác ghi/đọc nhiều bước dùng transaction.

## 4. Client CLI & state file

- Đường dẫn state: biến `NOTEAPP_STATE` nếu có, nếu không là `$HOME/.noteapp/state.json` (Windows: `%USERPROFILE%\.noteapp\state.json`). Quyền file `0600` trên POSIX.
- Nội dung state JSON:

```json
{
  "server_url": "http://127.0.0.1:8080",
  "token": "<JWT>",
  "username": "<username>",
  "salt_kek": "<base64url>",
  "wrapped_master": "<base64url>",
  "wrapped_priv": "<base64url>"
}
```

- **Không** lưu password, KEK, master key, private key, note key hay session key chưa bọc vào state file.
- Mỗi lệnh cần khóa sẽ hỏi password (nhập ẩn trên terminal), dẫn xuất KEK trong RAM, unwrap khóa cần dùng rồi zero hóa khi thoát. Biến `NOTEAPP_PASSWORD` chỉ dùng cho test/automation.
- Thứ tự ưu tiên server URL: `--server` (nếu lệnh hỗ trợ) > env `NOTEAPP_SERVER` > `server_url` trong state > `http://127.0.0.1:8080`.
- Quy ước lệnh (xem README): `register`, `login`, `add`, `list`, `get`, `delete`, `share`, `open`, `revoke`.
  - `add <file> [--id <id>]`: không có `--id` thì sinh 16 byte ngẫu nhiên; mỗi note một `note_key` 32 byte ngẫu nhiên.
  - `share <id> --to <user> --ttl <duration> [--max-views N]`: `--ttl` nhận `<số><đơn vị>` với `s|m|h|d` (ví dụ `10m`, `2h`), `expires_at = now + ttl`.
  - `open <url> --out <file>`: nhận cả URL đầy đủ `http://.../s/<id>` lẫn `<id>` trần.
  - `revoke <share_id>`: gọi `DELETE /api/shares/{id}`.
