# Thư viện vendor

Toàn bộ thư viện được commit vào thư mục này để **source tự chứa** — máy build chỉ cần compiler + CMake, không phải cài thêm thư viện mật mã nào.

## File nguồn / header-only (dùng chung mọi OS)

| File | Nguồn | Phiên bản | License |
|---|---|---|---|
| `sqlite3.c`, `sqlite3.h` | sqlite.org — SQLite amalgamation (`https://www.sqlite.org/2024/sqlite-amalgamation-3460100.zip`) | 3.46.1 | Public Domain |
| `httplib.h` | github.com/yhirose/cpp-httplib (`v0.16.0`) | v0.16.0 | MIT |
| `json.hpp` | github.com/nlohmann/json (single include) | v3.11.3 | MIT |

## OpenSSL (binary prebuilt theo OS, cùng 1 phiên bản)

Không vendor source OpenSSL; commit sẵn header + thư viện đã build cho từng nền tảng, cùng phiên bản (chốt: 3.5.x).

```
openssl/
├── win64/    include/openssl/*.h   lib/libcrypto.a (hoặc libcrypto.dll.a + libcrypto-3-x64.dll)   LICENSE
└── linux64/  include/openssl/*.h   lib/libcrypto.a                                               LICENSE
```

### Trạng thái vendor

- `third_party/openssl/linux64/`: **đã có sẵn** — OpenSSL 3.6.0, `linux-x86_64`, build từ source 3.6.0 `no-shared no-tests no-docs no-apps`, chỉ gồm header + `libcrypto.a` + `LICENSE` + `VERSION.txt`.
- `third_party/openssl/win64/`: **cần chạy 1 lần trên máy Windows** bằng `scripts/vendor_openssl_win.sh` (xem dưới).

### Tạo thư mục Win64 (chạy 1 lần trên máy Windows có MSYS2 UCRT64)

```bash
# trong MSYS2 UCRT64 shell
pacman -S mingw-w64-ucrt-x86_64-openssl
bash scripts/vendor_openssl_win.sh   # copy include/openssl, libcrypto*, LICENSE từ /ucrt64
```

Nếu gói không có `libcrypto.a`: script copy `libcrypto.dll.a` và `bin/libcrypto-3-x64.dll` để đặt cạnh `.exe`.

### Tạo thư mục Linux64 (chạy 1 lần trên máy Ubuntu cùng phiên bản)

```bash
sudo apt install libssl-dev
bash scripts/vendor_openssl_linux.sh   # copy /usr/include/openssl, libcrypto.a, LICENSE
```

Lưu ý: `libcrypto.a` static gắn với phiên bản glibc của máy tạo. Các máy khác chạy bản Ubuntu tương đương/mới hơn thì được; nếu lo, build OpenSSL `no-shared` trên đúng bản Ubuntu lab dùng.

Ghi rõ version + nguồn + license vào báo cáo (Apache-2.0 yêu cầu giữ LICENSE khi phân phối lại).
