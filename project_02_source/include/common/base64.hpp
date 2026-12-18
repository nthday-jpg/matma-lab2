#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

using Bytes = std::vector<std::uint8_t>;

// base64url KHÔNG padding (RFC 4648 §5).
std::string base64url_encode(const Bytes& data);
std::string base64url_encode(std::string_view text);

// Trả false nếu có '=', khoảng trắng, ký tự ngoài bảng chữ,
// hoặc các bit thừa cuối khác 0.
bool base64url_decode(std::string_view text, Bytes& out);

bool is_valid_base64url(std::string_view text);
