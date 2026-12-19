#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

using Bytes = std::vector<std::uint8_t>;

// Base64 chuẩn RFC 4648 §4 (bảng chữ A-Z a-z 0-9 + /, có padding '=').
std::string base64_encode(const Bytes& data);
std::string base64_encode(std::string_view text);

// Trả false nếu độ dài không phải bội số 4, có ký tự ngoài bảng chữ,
// hoặc '=' không nằm ở cuối / nhiều hơn 2 ký tự.
bool base64_decode(std::string_view text, Bytes& out);

bool is_valid_base64(std::string_view text);
