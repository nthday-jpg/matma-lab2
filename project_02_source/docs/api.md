# Contract

Mọi body là JSON UTF-8, trường nhị phân mã hóa base64 (không padding hay có padding: **base64url không padding**).
Lỗi trả `{"error": {"code": "E_...", "message": "..."}}` với HTTP status tương ứng.

## Quy ước

| Code | HTTP | Khi nào |
|---|---|---|
| `E_BAD_REQUEST` | 400 | JSON sai, thiếu trường, base64/độ dài không hợp lệ |
| `E_AUTH` | 401 | Sai mật khẩu / thiếu hoặc sai JWT / JWT hết hạn |
| `E_FORBIDDEN` | 403 | Không phải chủ note, không đúng recipient, đã revoke, hết lượt xem |
| `E_NOT_FOUND` | 404 | Không tồn tại user/note/share |
| `E_EXPIRED` | 410 | Share quá `expires_at` |
| `E_CONFLICT` | 409 | Username đã tồn tại |

## Endpoint

| Method | Path | Auth | Request | Response |
|---|---|---|---|---|
| POST | `/api/register` | – | `username, password, salt_kek, pubkey, wrapped_master, wrapped_priv` | `201 {username}` |
| POST | `/api/login` | – | `username, password` | `{token, salt_kek, wrapped_master, wrapped_priv}` |
| GET | `/api/me` | Bearer | – | `{username, pubkey}` |
| GET | `/api/users/{name}/pubkey` | Bearer | – | `{pubkey}` |
| POST | `/api/notes` | Bearer | `id, nonce, ciphertext, aad, wrapped_key` | `201 {id}` |
| GET | `/api/notes` | Bearer | – | `[{id, created_at}]` |
| GET | `/api/notes/{id}` | Bearer | – | `{id, nonce, ciphertext, aad, wrapped_key}` |
| DELETE | `/api/notes/{id}` | Bearer | – | `204` |
| POST | `/api/shares` | Bearer | `note_id, recipient, eph_pub, nonce, ciphertext, aad, expires_at, max_views` | `201 {id, url}` |
| GET | `/api/shares/{id}` | Bearer | – | `{note_id, eph_pub, nonce, ciphertext, aad, expires_at}` |
| DELETE | `/api/shares/{id}` | Bearer | – | `204` |

Ghi chú:
- `id` của note/share sinh ngẫu nhiên 128-bit ở client (base64url) hoặc server sinh cho share — chốt: **share_id do server sinh**, note `id` do client sinh.
- Trường `salt_kek` do client sinh lúc đăng ký, server chỉ lưu và trả lại khi login.
- Server kiểm tra thứ tự: JWT → tồn tại → revoked → hạn → lượt xem (trong transaction).
