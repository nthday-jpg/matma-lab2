# Ứng dụng chia sẻ ghi chú bảo mật (C++20, CLI + server)

Đồ án môn Nhập môn mã hóa mật mã. Ứng dụng gồm **server** lưu trữ ciphertext và **client CLI** mã hóa/giải mã ngay trên máy người dùng. Server không bao giờ thấy nội dung ghi chú, khóa ghi chú hay khóa phiên.

---

## 1. Chức năng

| Nhóm | Chức năng | Mô tả ngắn |
|---|---|---|
| Xác thực | Đăng ký | Sinh master key + cặp khóa X25519 ở client, wrap bằng khóa dẫn xuất từ password; server lưu hash + salt + pepper |
| | Đăng nhập | Xác minh password (scrypt + salt + pepper), trả JWT HS256; client dẫn xuất lại KEK để mở khóa |
| | Phiên làm việc | JWT có thời hạn, gửi kèm header `Authorization: Bearer <token>` |
| Mã hóa | Thêm ghi chú | Client sinh khóa 32B riêng cho từng ghi chú, mã hóa file bằng AES-256-GCM (AAD = `note_id`), wrap khóa bằng master key rồi mới upload |
| | Xem/giải mã | Client tải ciphertext + khóa đã wrap, unwrap rồi giải mã bằng AES-256-GCM |
| | Xóa ghi chú | Xóa bản ghi trên server |
| Quản lý | Liệt kê | Xem danh sách `id`, thời gian tạo (không thấy nội dung) |
| Chia sẻ E2EE | Tạo chia sẻ | Chọn người nhận, TTL, số lượt xem tối đa; dùng X25519 (ephemeral × static của người nhận) + HKDF-SHA256 tạo session key, mã hóa lại ghi chú bằng session key, hủy session key sau khi dùng |
| | Mở URL tạm thời | Recipient mở `http://<host>:<port>/s/<share_id>`; server kiểm tra đăng nhập, đúng người nhận, còn hạn, còn lượt; client tái tạo session key từ DH rồi giải mã |
| | Thu hồi | Chủ ghi chú revoke share ngay lập tức |
| Giới hạn truy cập | Hết hạn / quá lượt | Server từ chối (`E_EXPIRED` / `E_FORBIDDEN`) và thread nền xóa bản ghi hết hạn |
| Khác | Xuất file | Giải mã ghi chú ra file gốc theo đường dẫn `--out` |

### Lệnh CLI dự kiến

```
noteapp register <username>
noteapp login <username>
noteapp add <file> [--id <id>]
noteapp list
noteapp get <id> --out <file>
noteapp delete <id>
noteapp share <id> --to <user> --ttl 10m [--max-views 1]
noteapp open <url> --out <file>
noteapp revoke <share_id>
```

Server chạy riêng: `noteapp-server` (cổng mặc định `8080`, bind `127.0.0.1`).

---

## 2. Build

Toolchain cài 1 lần; thư viện đã vendor trong `third_party/` nên không cần cài thêm:

```bash
# Ubuntu
sudo apt install build-essential cmake ninja-build
# Windows (MSYS2 UCRT64 shell) — không cần WSL
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja
```

Sau đó, trong `project_02_source` (Terminal Ubuntu / MSYS2 UCRT64 trên Windows), lệnh giống hệt nhau:

```bash
cmake --preset dev
cmake --build --preset dev
```

Ra `build/dev/noteapp-server` và `build/dev/noteapp` (`.exe` trên Windows). Bản release: `--preset release`. Build kèm test: thêm `-DNOTEAPP_BUILD_TESTS=ON` khi configure. Chi tiết vendor OpenSSL: `third_party/README.md`.

---

## 3. Package và công cụ

### Nguyên tắc: **một phiên bản OpenSSL duy nhất, vendor theo nền tảng**

OpenSSL là package mật mã duy nhất; **một phiên bản** (chốt 3.5.x) dùng cho cả hai OS, nhưng mỗi OS cần binary đã build riêng (không dùng chung một file được). Hai binary này được **commit sẵn vào `third_party/openssl/`** để source tự chứa, không phải cài thêm thư viện mật mã trên máy build.

| Thành phần | Package / phiên bản | Vai trò | Ghi chú |
|---|---|---|---|
| Mật mã | **OpenSSL 3.6.0** — vendor `third_party/openssl/{win64,linux64}` (header + `libcrypto` static) | AES-256-GCM, X25519, HKDF-SHA256, HMAC-SHA256 (JWT), scrypt (password hash + KEK), `RAND_bytes` | Chỉ cần 1 bản đúng OS trên mỗi máy; kèm `LICENSE` (Apache-2.0) |
| CSDL | SQLite amalgamation 3.46.x (`sqlite3.c`, `sqlite3.h`) | Lưu users/notes/shares | Vendor trong `third_party/` |
| HTTP | cpp-httplib v0.16.x (`httplib.h`, header-only) | HTTP server + HTTP client | Vendor trong `third_party/` |
| JSON | nlohmann/json v3.11.3 (`json.hpp`, header-only) | Request/response, state file | Vendor trong `third_party/` |
| Test | Catch2 v3.5 (hoặc assert thủ công) | Unit test | Chỉ dùng ở `project_02_test/` |
| Build | CMake ≥ 3.20, GCC 12+ / Clang 15+ (Windows: MSYS2 UCRT64 g++) | Build 2 target `noteapp-server`, `noteapp` | Ghi phiên bản chính xác vào báo cáo |

Vì sao không dùng Argon2id: ràng buộc "một package crypto duy nhất" → dùng **scrypt** (`EVP_PBE_scrypt`, N=2^15, r=8, p=1) có sẵn trong OpenSSL cho cả password hash (salt + pepper) và dẫn xuất KEK (salt khác). Argon2id được ghi ở mục "Cải tiến tương lai".

### Build trên hai nền tảng (không cần WSL)

Code C++ và CMake giống nhau; chỉ khác binary OpenSSL mà CMake trỏ tới:

| | Ubuntu | Windows native (MSYS2 UCRT64) |
|---|---|---|
| Compiler | `g++` (apt `build-essential`) | `g++` trong MSYS2 UCRT64 |
| OpenSSL | `third_party/openssl/linux64` | `third_party/openssl/win64` |
| Liên kết | `-lcrypto -lpthread -ldl` | `-lcrypto -lws2_32 -lcrypt32 -lbcrypt` + `-static -static-libgcc -static-libstdc++` → 1 file `.exe` độc lập, không cần DLL |
| Cách tạo thư mục vendor | `scripts/vendor_openssl_linux.sh` (copy header + `libcrypto.a` từ máy đã cài `libssl-dev`) | `scripts/vendor_openssl_win.sh` (copy từ `C:\msys64\ucrt64` sau khi cài gói `openssl`) |

`CMakeLists.txt` chọn thư mục theo `WIN32`; không gọi `find_package(OpenSSL)` mặc định mà trỏ thẳng vào `third_party/openssl/<os>` để build ra kết quả giống nhau trên mọi máy. Nếu gói MSYS2 không có `libcrypto.a`, dùng `libcrypto.dll.a` + copy `libcrypto-3-x64.dll` cạnh exe.

---

## 4. Cấu trúc thư mục (draft)

```
<repo>/
├── README.md                          # file này
├── lab02.pdf                          # đề bài (không nộp)
├── project_02_source/                 # mã nguồn -> nộp nguyên thư mục
│   ├── CMakeLists.txt                 # (bước tiếp theo) 2 target server + cli
│   ├── CMakePresets.json              # preset dev / release (Ninja)
│   ├── cmake/                         # module CMake phụ trợ nếu cần
│   ├── scripts/                       # vendor_openssl_linux.sh / vendor_openssl_win.sh
│   ├── docs/
│   │   └── api.md                     # hợp đồng HTTP + JSON dùng chung A/B
│   ├── third_party/                   # sqlite3.c/h, httplib.h, json.hpp + README nguồn tải
│   │   └── openssl/{win64,linux64}/   # include/openssl + lib/libcrypto.a + LICENSE (vendor sẵn)
│   ├── include/
│   │   ├── common/                    # dto.hpp, base64.hpp (dùng chung)
│   │   ├── server/                    # db.hpp, auth.hpp, api.hpp   (A)
│   │   └── crypto/                    # crypto.hpp                    (B)
│   └── src/
│       ├── common/                    # cài đặt DTO/base64
│       ├── server/                    # db.cpp, auth.cpp, api.cpp, main.cpp (A)
│       ├── crypto/                    # crypto.cpp — toàn bộ OpenSSL nằm ở đây (B)
│       └── cli/                       # main.cpp, state.cpp, commands.cpp (B)
├── project_02_report/                 # báo cáo PDF (nộp)
└── project_02_test/                   # test (nộp)
    ├── unit/                          # test_db/auth (A), test_crypto (B)
    ├── integration/                   # kịch bản chạy server + CLI end-to-end
    └── testdata/                      # file mẫu .txt, .pdf, ảnh nhỏ
```

Quy tắc phụ thuộc: `common` không phụ thuộc gì; `server` không `#include` OpenSSL trực tiếp (chỉ `auth.cpp` gọi wrapper mật mã cho HMAC/scrypt); `cli` và `crypto` không biết SQL. `include/crypto/crypto.hpp` là ranh giới duy nhất che OpenSSL.

---

## 5. Kiến trúc dự kiến

### 5.1 Sơ đồ thành phần

```
┌────────────────────────────── client (CLI `noteapp`) ──────────────────────────────┐
│  commands.cpp  ──►  state.cpp (~/.noteapp/state.json: token, server url)           │
│       │                                                                             │
│       ├──►  crypto.cpp  (OpenSSL)                                                   │
│       │       · scrypt(password, salt) -> KEK                                       │
│       │       · AES-256-GCM wrap/unwrap khóa                                        │
│       │       · X25519 + HKDF -> session key                                        │
│       │       · zero hóa khóa sau khi dùng                                          │
│       ▼                                                                             │
│  httplib::Client ── HTTP/JSON (ciphertext, base64) ──┐                              │
└───────────────────────────────────────────────────────┼─────────────────────────────┘
                                                        ▼
┌────────────────────────────── server (`noteapp-server`) ───────────────────────────┐
│  api.cpp  (route, middleware JWT, validate input, kiểm tra hạn/lượt/revoke)        │
│     │                                                                               │
│     ├──► auth.cpp   (scrypt hash + pepper, HMAC-SHA256 ký/verify JWT) —— OpenSSL   │
│     ▼                                                                               │
│  db.cpp  (prepared statements, transaction; wrapper RAII quanh sqlite3)             │
│     ▼                                                                               │
│  SQLite (WAL): users │ notes │ shares        cleanup thread xóa share hết hạn       │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

Điểm cốt lõi: server chỉ giữ **blob base64 + metadata**; mọi khóa bí mật (master key, private key X25519, note key, session key) tồn tại ở client hoặc ở dạng đã wrap.

### 5.2 Phân cấp khóa

```
password ──scrypt(salt_kek)──► KEK ──AES-GCM──► wrapped_master (server giữ, client có thể mở)
                                     └────────► wrapped_priv  (private key X25519)

master key ──AES-GCM──► wrapped_key(note)      (mỗi note một note_key ngẫu nhiên 32B)
note_key   ──AES-GCM──► ciphertext(nội dung ghi chú, AAD = note_id)

share: X25519(eph_priv, recipient_pub) ──HKDF(salt=share_id)──► session_key
                                                                    └──AES-GCM──► ciphertext trong share
```

### 5.3 Luồng chính

**Đăng ký:** client sinh `master_key`, cặp `X25519`, `salt_kek` → tính `KEK`, wrap khóa → gửi `{username, password, salt_kek, pubkey, wrapped_master, wrapped_priv}`; server tính scrypt(password + pepper) lưu DB.

**Đăng nhập:** server trả `{token, salt_kek, wrapped_master, wrapped_priv}`; client tính `KEK`, unwrap để dùng trong phiên (chỉ giữ trong RAM).

**Thêm / đọc ghi chú:** ciphertext + khóa đã wrap upload/download; giải mã tại client.

**Chia sẻ:** A chọn B + TTL + `max_views` → sinh cặp X25519 tạm → DH với `B_pub` → `session_key` → giải mã note rồi mã hóa lại bằng `session_key` → upload `{note_id, recipient, eph_pub, nonce, ciphertext, expires_at, max_views}` → `session_key` zero → trả URL `/s/<share_id>`. B mở URL → server kiểm tra JWT + recipient + hạn + lượt xem + chưa revoke → trả `eph_pub` + ciphertext → B tính `X25519(B_priv, eph_pub)` → `session_key` → giải mã → nhận file → zero.

### 5.4 Mô hình dữ liệu

| Bảng | Cột chính |
|---|---|
| `users` | `id, username UNIQUE, pass_hash, salt_pw, salt_kek, pubkey, wrapped_master, wrapped_priv, created_at` |
| `notes` | `id, owner_id → users, nonce, ciphertext, aad, wrapped_key, created_at` |
| `shares` | `id, note_id, sender_id, recipient, eph_pub, nonce, ciphertext, aad, expires_at, max_views, views, revoked` |

Pepper và `JWT_SECRET` đọc từ biến môi trường, không nằm trong DB.

### 5.5 API tóm tắt (chi tiết trong `docs/api.md`)

`POST /api/register`, `POST /api/login`, `GET /api/me`, `GET /api/users/{name}/pubkey`, `POST/GET /api/notes`, `GET/DELETE /api/notes/{id}`, `POST/GET /api/shares`, `GET /api/shares/{id}`, `DELETE /api/shares/{id}`.

Mã lỗi JSON thống nhất: `E_AUTH`, `E_FORBIDDEN`, `E_EXPIRED`, `E_BAD_REQUEST`, `E_NOT_FOUND`, `E_CONFLICT`. JWT chỉ dùng cho phiên đăng nhập; URL tạm thời là `share_id` random 128-bit tra DB.

### 5.6 Phân vai

- **A (server/DB/auth):** `db.*`, `auth.*`, `api.*`, `main.cpp` server, `test_db/auth/api`.
- **B (crypto/CLI):** `crypto.*`, `cli/*`, `test_crypto`, `test_integration`.
- Dùng chung: `common/dto.hpp`, `common/base64.hpp`, `docs/api.md`, `third_party/`.
