# Thư viện vendor

Toàn bộ thư viện đã commit sẵn trong thư mục này — máy build chỉ cần compiler + CMake, không phải cài thêm thư viện mật mã nào.

## File nguồn / header-only (dùng chung mọi OS)

| File | Nguồn | Phiên bản | License |
|---|---|---|---|
| `sqlite3.c`, `sqlite3.h` | sqlite.org — SQLite amalgamation (`https://www.sqlite.org/2024/sqlite-amalgamation-3460100.zip`) | 3.46.1 | Public Domain |
| `httplib.h` | github.com/yhirose/cpp-httplib (`v0.16.0`) | v0.16.0 | MIT |
| `json.hpp` | github.com/nlohmann/json (single include) | v3.11.3 | MIT |

## OpenSSL 3.6.0 (header + thư viện, vendor theo OS)

```
openssl/
├── win64/    include/openssl/*.h   lib/libcrypto.a + libcrypto.dll.a   LICENSE   VERSION.txt
└── linux64/  include/openssl/*.h   lib/libcrypto.a                     LICENSE   VERSION.txt
```

- `linux64/`: OpenSSL 3.6.0 build từ source (`linux-x86_64`, `no-shared no-tests no-docs no-apps`), gồm header + `libcrypto.a` + `LICENSE`.
- `win64/`: OpenSSL 3.6.0 trích từ gói MSYS2 `mingw-w64-ucrt-x86_64-openssl-3.6.0-1` (gồm cả `libcrypto.a` static và `libcrypto.dll.a`), kèm `LICENSE`.
- `cmake --preset dev` tự chọn đúng thư mục theo OS; **không cần làm gì thêm** để build.

Ghi rõ version + nguồn + license vào báo cáo (Apache-2.0 yêu cầu giữ LICENSE khi phân phối lại).
