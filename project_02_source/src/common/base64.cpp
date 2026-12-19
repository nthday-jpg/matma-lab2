#include "common/base64.hpp"

#include <openssl/evp.h>

#include <climits>
#include <utility>

namespace {

bool is_base64_char(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '+' || c == '/';
}

std::string encode_raw(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return {};
    }
    if (size > static_cast<std::size_t>(INT_MAX)) {
        return {};
    }

    // 4 * ceil(size / 3) ký tự + '\0' do EVP_EncodeBlock ghi thêm.
    std::string out(4 * ((size + 2) / 3) + 1, '\0');
    const int written = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(out.data()), data,
        static_cast<int>(size));
    if (written < 0) {
        return {};
    }
    out.resize(static_cast<std::size_t>(written));
    return out;
}

}  // namespace

std::string base64_encode(const Bytes& data) {
    return encode_raw(data.data(), data.size());
}

std::string base64_encode(std::string_view text) {
    return encode_raw(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
}

bool base64_decode(std::string_view text, Bytes& out) {
    if (text.empty()) {
        out.clear();
        return true;
    }
    if (text.size() % 4 != 0 || text.size() > static_cast<std::size_t>(INT_MAX)) {
        return false;
    }

    // Padding chỉ được nằm ở cuối và tối đa 2 ký tự.
    std::size_t padding = 0;
    while (padding < text.size() && text[text.size() - 1 - padding] == '=') {
        ++padding;
    }
    if (padding > 2) {
        return false;
    }

    const std::size_t data_len = text.size() - padding;
    for (std::size_t i = 0; i < data_len; ++i) {
        if (!is_base64_char(text[i])) {
            return false;
        }
    }

    Bytes decoded(text.size() / 4 * 3);
    const int written = EVP_DecodeBlock(
        decoded.data(), reinterpret_cast<const unsigned char*>(text.data()),
        static_cast<int>(text.size()));
    if (written < 0 || static_cast<std::size_t>(written) < padding) {
        return false;
    }

    // EVP_DecodeBlock tính cả byte padding vào kết quả trả về.
    decoded.resize(static_cast<std::size_t>(written) - padding);
    out = std::move(decoded);
    return true;
}

bool is_valid_base64(std::string_view text) {
    Bytes decoded;
    return base64_decode(text, decoded);
}
