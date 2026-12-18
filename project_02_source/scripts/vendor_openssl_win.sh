#!/usr/bin/env bash
# Chạy trong MSYS2 UCRT64 shell trên Windows:
#   pacman -S --needed mingw-w64-ucrt-x86_64-openssl
#   bash scripts/vendor_openssl_win.sh
# Copy header + thu vien OpenSSL tu MSYS2 UCRT64 vao third_party/openssl/win64.
set -euo pipefail

SRC="${MSYSTEM_PREFIX:-/ucrt64}"
DST="$(cd "$(dirname "$0")/.." && pwd)/third_party/openssl/win64"

if [ ! -d "$SRC/include/openssl" ]; then
  echo "Khong thay $SRC/include/openssl. Da cai goi openssl trong MSYS2 UCRT64 chua?" >&2
  exit 1
fi

mkdir -p "$DST/include" "$DST/lib" "$DST/bin"
cp -r "$SRC/include/openssl" "$DST/include/"
cp -r "$SRC/include/x86_64-pc-mingw32" "$DST/include/" 2>/dev/null || true

if [ -f "$SRC/lib/libcrypto.a" ]; then
  cp "$SRC/lib/libcrypto.a" "$DST/lib/"
else
  cp "$SRC/lib/libcrypto.dll.a" "$DST/lib/"
  cp "$SRC/bin"/libcrypto-3-*.dll "$DST/bin/" 2>/dev/null || \
  cp "$SRC/bin"/libcrypto-3-x64.dll "$DST/bin/"
fi

# LICENSE + version (Apache-2.0)
for f in "$SRC/share/licenses/openssl/LICENSE.txt" "$SRC/share/doc/openssl/LICENSE.txt"; do
  [ -f "$f" ] && cp "$f" "$DST/LICENSE" && break
done
openssl version > "$DST/VERSION.txt" 2>/dev/null || true

echo "Da copy OpenSSL vao $DST"
ls -la "$DST" "$DST/lib"
