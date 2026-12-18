#include "common/base64.hpp"

// TODO(B): cài đặt base64url không padding, decode kiểm tra chuẩn tắc.

std::string base64url_encode(const Bytes&) { return {}; }

std::string base64url_encode(std::string_view) { return {}; }

bool base64url_decode(std::string_view, Bytes&) { return false; }

bool is_valid_base64url(std::string_view) { return false; }
