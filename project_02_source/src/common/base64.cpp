#include "common/base64.hpp"

#include <algorithm>
#include <utility>

namespace {

constexpr char kAlphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// Trả về giá trị 0..63, hoặc -1 nếu ký tự không thuộc bảng chữ base64url.
int decode_char(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

// Encode mảng byte thô. Nhóm cuối thiếu byte được coi như byte 0 và chỉ
// xuất số ký tự tương ứng (2 hoặc 3 ký tự thay vì 4).
std::string encode_raw(const std::uint8_t* data, std::size_t size) {
    std::string out;
    const std::size_t full_groups = size / 3;
    const std::size_t remainder = size % 3;
    out.reserve(full_groups * 4 + (remainder == 1 ? 2 : remainder == 2 ? 3 : 0));

    for (std::size_t i = 0; i < size; i += 3) {
        const std::size_t remaining = size - i;
        const std::uint8_t b0 = data[i];
        const std::uint8_t b1 = remaining > 1 ? data[i + 1] : 0;
        const std::uint8_t b2 = remaining > 2 ? data[i + 2] : 0;

        // Một nhóm 3 byte = 24 bit, chia thành 4 nhóm 6 bit:
        //   b0: AAAAAABB   b1: BBBBCCCC   b2: CCDDDDDD
        //   ký tự 0 = AAAAAA, ký tự 1 = AABBBB,
        //   ký tự 2 = BBBBCC, ký tự 3 = CCDDDD.
        const unsigned c0 = (b0 & 0xFC) >> 2;
        const unsigned c1 = ((b0 & 0x03) << 4) | ((b1 & 0xF0) >> 4);
        const unsigned c2 = ((b1 & 0x0F) << 2) | ((b2 & 0xC0) >> 6);
        const unsigned c3 = b2 & 0x3F;

        out.push_back(kAlphabet[c0]);
        out.push_back(kAlphabet[c1]);
        if (remaining > 1) {
            out.push_back(kAlphabet[c2]);
        }
        if (remaining > 2) {
            out.push_back(kAlphabet[c3]);
        }
    }
    return out;
}

}  // namespace

std::string base64url_encode(const Bytes& data) {
    return encode_raw(data.data(), data.size());
}

std::string base64url_encode(std::string_view text) {
    return encode_raw(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
}

bool base64url_decode(std::string_view text, Bytes& out) {
    Bytes decoded;
    decoded.reserve((text.size() / 4) * 3 + 2);

    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t chunk = std::min<std::size_t>(4, text.size() - pos);

        // Độ dài dư 1 ký tự không thể biểu diễn byte nào.
        if (chunk == 1) {
            return false;
        }

        int values[4] = {0, 0, 0, 0};
        for (std::size_t i = 0; i < chunk; ++i) {
            values[i] = decode_char(text[pos + i]);
            if (values[i] < 0) {
                return false;  // '=', khoảng trắng hoặc ký tự ngoài bảng chữ
            }
        }

        // Kiểm tra bit thừa cuối bằng 0 (encode chuẩn tắc, không padding).
        if (chunk == 2 && (values[1] & 0x0F) != 0) {
            return false;
        }
        if (chunk == 3 && (values[2] & 0x03) != 0) {
            return false;
        }

        // Ghép 4 nhóm 6 bit thành 3 byte 8 bit:
        //   byte 0 = 2 bit thấp của values[0] + 4 bit cao của values[1]
        //   byte 1 = 4 bit thấp của values[1] + 2 bit cao của values[2]
        //   byte 2 = 2 bit thấp của values[2] + 6 bit của values[3]
        if (chunk >= 2) {
            decoded.push_back(
                static_cast<std::uint8_t>((values[0] << 2) | (values[1] >> 4)));
        }
        if (chunk >= 3) {
            decoded.push_back(static_cast<std::uint8_t>(
                ((values[1] & 0x0F) << 4) | (values[2] >> 2)));
        }
        if (chunk == 4) {
            decoded.push_back(
                static_cast<std::uint8_t>(((values[2] & 0x03) << 6) | values[3]));
        }

        pos += chunk;
    }

    out = std::move(decoded);
    return true;
}

bool is_valid_base64url(std::string_view text) {
    Bytes decoded;
    return base64url_decode(text, decoded);
}
