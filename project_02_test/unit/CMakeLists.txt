# Placeholder cho unit test (bật bằng -DNOTEAPP_BUILD_TESTS=ON).
# TODO: thêm test_db/auth/api (A) và test_crypto (B) tại đây.

add_executable(test_base64 test_base64.cpp)
target_link_libraries(test_base64 PRIVATE common)
add_test(NAME test_base64 COMMAND test_base64)
