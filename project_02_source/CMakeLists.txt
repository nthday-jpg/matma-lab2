cmake_minimum_required(VERSION 3.20)
project(noteapp VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(TP "${CMAKE_CURRENT_SOURCE_DIR}/third_party")

# ---------------------------------------------------------------------------
# OpenSSL vendor theo OS (xem third_party/README.md)
# ---------------------------------------------------------------------------
if(WIN32)
  set(OPENSSL_DIR "${TP}/openssl/win64")
else()
  set(OPENSSL_DIR "${TP}/openssl/linux64")
endif()

set(OPENSSL_DLL "")
if(EXISTS "${OPENSSL_DIR}/lib/libcrypto.a")
  set(OPENSSL_CRYPTO_LIB "${OPENSSL_DIR}/lib/libcrypto.a")   # static -> không cần DLL
elseif(EXISTS "${OPENSSL_DIR}/lib/libcrypto.dll.a")
  set(OPENSSL_CRYPTO_LIB "${OPENSSL_DIR}/lib/libcrypto.dll.a")
  file(GLOB OPENSSL_DLL "${OPENSSL_DIR}/bin/libcrypto-*.dll")
else()
  message(FATAL_ERROR
    "Không thấy OpenSSL vendor trong ${OPENSSL_DIR}. Xem third_party/README.md")
endif()

add_library(openssl_crypto UNKNOWN IMPORTED)
set_target_properties(openssl_crypto PROPERTIES
  IMPORTED_LOCATION "${OPENSSL_CRYPTO_LIB}"
  INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_DIR}/include")

# ---------------------------------------------------------------------------
# Thư viện vendor khác
# ---------------------------------------------------------------------------
add_library(sqlite3 STATIC "${TP}/sqlite3.c")
target_include_directories(sqlite3 PUBLIC "${TP}")

add_library(common STATIC
  src/common/dto.cpp
  src/common/base64.cpp)
target_include_directories(common PUBLIC include "${TP}")

# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------
add_executable(noteapp-server
  src/server/main.cpp
  src/server/api.cpp
  src/server/auth.cpp
  src/server/db.cpp)
target_include_directories(noteapp-server PRIVATE include/server)
target_link_libraries(noteapp-server PRIVATE common sqlite3 openssl_crypto)

add_executable(noteapp
  src/cli/main.cpp
  src/cli/commands.cpp
  src/cli/state.cpp
  src/crypto/crypto.cpp)
target_include_directories(noteapp PRIVATE include/crypto)
target_link_libraries(noteapp PRIVATE common openssl_crypto)
# chú ý: CLI không link sqlite3 — hai bên không dùng chung tầng DB

# ---------------------------------------------------------------------------
# Cảnh báo + thư viện hệ thống theo OS
# ---------------------------------------------------------------------------
set(APP_TARGETS noteapp noteapp-server)
foreach(t IN LISTS APP_TARGETS)
  if(MSVC)
    target_compile_options(${t} PRIVATE /W4 /utf-8)
  else()
    target_compile_options(${t} PRIVATE -Wall -Wextra -Wpedantic)
  endif()

  if(WIN32)
    target_link_libraries(${t} PRIVATE ws2_32 crypt32 bcrypt)
    if(MINGW)
      # 1 file .exe độc lập, không cần DLL runtime của MSYS2
      target_link_options(${t} PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
  else()
    target_link_libraries(${t} PRIVATE pthread dl)
  endif()
endforeach()

# Nếu OpenSSL ở dạng DLL: copy DLL cạnh .exe sau khi build
if(OPENSSL_DLL)
  foreach(t IN LISTS APP_TARGETS)
    add_custom_command(TARGET ${t} POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E copy_if_different ${OPENSSL_DLL} $<TARGET_FILE_DIR:${t}>)
  endforeach()
endif()

# ---------------------------------------------------------------------------
# Test (bật bằng -DNOTEAPP_BUILD_TESTS=ON; nằm ở ../project_02_test/unit)
# ---------------------------------------------------------------------------
option(NOTEAPP_BUILD_TESTS "Build unit tests" OFF)
if(NOTEAPP_BUILD_TESTS)
  enable_testing()
  add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../project_02_test/unit" test_unit)
endif()
