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
target_link_libraries(common PUBLIC openssl_crypto)

# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------
add_executable(noteapp-server
  src/server/main.cpp
  src/server/api.cpp
  src/server/auth.cpp
  src/server/db.cpp
  src/crypto/crypto.cpp)
target_include_directories(noteapp-server PRIVATE include/server)
target_link_libraries(noteapp-server PRIVATE common sqlite3 openssl_crypto)

add_executable(noteapp
  src/cli/main.cpp
  src/cli/commands/commands.cpp
  src/cli/commands/commands_auth.cpp
  src/cli/commands/commands_notes.cpp
  src/cli/commands/commands_share.cpp
  src/cli/commands/cli_util.cpp
  src/cli/commands/api_client.cpp
  src/cli/commands/crypto_ops.cpp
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
# Test bảo mật (project_02_test/) - bật/tắt bằng -DBUILD_TESTING=ON/OFF
# ---------------------------------------------------------------------------
include(CTest)
if(BUILD_TESTING)
  set(SECURITY_UNIT_TEST
      "${CMAKE_CURRENT_SOURCE_DIR}/../project_02_test/unit/test_security.cpp")
  if(EXISTS "${SECURITY_UNIT_TEST}")
    add_executable(noteapp-security-tests
      ${SECURITY_UNIT_TEST}
      src/server/auth.cpp
      src/crypto/crypto.cpp)
    target_include_directories(noteapp-security-tests PRIVATE include/server)
    target_link_libraries(noteapp-security-tests PRIVATE common openssl_crypto)
    if(MSVC)
      target_compile_options(noteapp-security-tests PRIVATE /W4 /utf-8)
    else()
      target_compile_options(noteapp-security-tests PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME security-unit COMMAND noteapp-security-tests)
  endif()

  set(SECURITY_E2E
      "${CMAKE_CURRENT_SOURCE_DIR}/../project_02_test/integration/security_e2e.sh")
  if(UNIX AND EXISTS "${SECURITY_E2E}")
    add_test(NAME security-e2e
      COMMAND bash "${SECURITY_E2E}" $<TARGET_FILE:noteapp-server> $<TARGET_FILE:noteapp>)
    set_tests_properties(security-e2e PROPERTIES TIMEOUT 120)
  endif()
endif()
