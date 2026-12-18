#include "common/base64.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace {

int g_failures = 0;

void check(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++g_failures;
    }
}

std::string run_command(const std::string& command) {
    FILE* pipe = popen(command.c_str(), "r");
    if (pipe == nullptr) {
        throw std::runtime_error("popen failed: " + command);
    }

    std::string output;
    char buffer[4096];
    std::size_t n = 0;
    while ((n = std::fread(buffer, 1, sizeof(buffer), pipe)) > 0) {
        output.append(buffer, n);
    }

    const int status = pclose(pipe);
    if (status != 0) {
        throw std::runtime_error("command failed: " + command);
    }
    return output;
}

std::string write_temp_file(const Bytes& data) {
    char path[] = "/tmp/base64_test_XXXXXX";
    const int fd = mkstemp(path);
    if (fd < 0) {
        throw std::runtime_error("mkstemp failed");
    }

    std::size_t offset = 0;
    while (offset < data.size()) {
        const ssize_t written =
            ::write(fd, data.data() + offset, data.size() - offset);
        if (written <= 0) {
            ::close(fd);
            std::remove(path);
            throw std::runtime_error("write temp file failed");
        }
        offset += static_cast<std::size_t>(written);
    }
    ::close(fd);
    return path;
}

// /usr/bin/base64 dùng base64 chuẩn (+ / và có padding). Chuyển sang base64url
// không padding để so sánh với cài đặt của mình.
std::string standard_to_base64url(const std::string& standard) {
    std::string url;
    url.reserve(standard.size());
    for (char c : standard) {
        if (c == '=') {
            continue;
        }
        if (c == '+') {
            url.push_back('-');
        } else if (c == '/') {
            url.push_back('_');
        } else {
            url.push_back(c);
        }
    }
    return url;
}

void check_against_system_base64(const Bytes& data, std::mt19937& rng,
                                 const std::string& label) {
    const std::string path = write_temp_file(data);
    std::string system_output;
    try {
        system_output = run_command("base64 -w0 " + path);
    } catch (...) {
        std::remove(path.c_str());
        throw;
    }
    std::remove(path.c_str());

    const std::string expected = standard_to_base64url(system_output);
    const std::string actual = base64url_encode(data);

    check(actual == expected, label + ": encode(Bytes) khác /usr/bin/base64");

    const std::string text_input =
        data.empty() ? std::string()
                     : std::string(reinterpret_cast<const char*>(data.data()),
                                   data.size());
    const std::string actual_from_text = base64url_encode(std::string_view(text_input));
    check(actual_from_text == expected,
          label + ": encode(string_view) khác /usr/bin/base64");

    Bytes decoded;
    check(base64url_decode(expected, decoded) && decoded == data,
          label + ": decode chuỗi tham chiếu sai");
    check(base64url_decode(actual, decoded) && decoded == data,
          label + ": decode chuỗi tự encode sai");
    check(is_valid_base64url(expected), label + ": is_valid_base64url tham chiếu sai");
    check(is_valid_base64url(actual), label + ": is_valid_base64url tự encode sai");

    // Tiêu thụ rng để mỗi label khác dữ liệu ngay cả khi gọi cùng size.
    volatile unsigned discard = rng();
    (void)discard;
}

void test_known_vectors() {
    check(base64url_encode(std::string_view("")) == "", "encode rỗng");
    check(base64url_encode(std::string_view("f")) == "Zg", "encode 'f'");
    check(base64url_encode(std::string_view("fo")) == "Zm8", "encode 'fo'");
    check(base64url_encode(std::string_view("foo")) == "Zm9v", "encode 'foo'");
    check(base64url_encode(std::string_view("foob")) == "Zm9vYg", "encode 'foob'");
    check(base64url_encode(std::string_view("fooba")) == "Zm9vYmE", "encode 'fooba'");
    check(base64url_encode(std::string_view("foobar")) == "Zm9vYmFy", "encode 'foobar'");

    const Bytes high_bytes = {0xFB, 0xFF};
    check(base64url_encode(high_bytes) == "-_8", "encode {0xFB, 0xFF}");

    Bytes out;
    check(base64url_decode("", out) && out.empty(), "decode rỗng");
    check(base64url_decode("-_8", out) && out == high_bytes, "decode '-_8'");
}

void test_invalid_inputs() {
    const char* cases[] = {
        "Zg==",     // có padding '='
        "Zg",       // hợp lệ, sẽ được kiểm riêng bên dưới
        "Z g",      // có khoảng trắng
        "Zh",       // bit thừa cuối khác 0 (non-canonical)
        "Zm9",      // bit thừa cuối khác 0 (non-canonical)
        "Z",        // độ dài dư 1 ký tự
        "AAAA=",    // có padding
        "====",     // padding
        "Zm9v\n",   // xuống dòng
    };

    Bytes out;
    for (const char* input : cases) {
        if (std::strcmp(input, "Zg") == 0) {
            check(base64url_decode(input, out) && out == Bytes{'f'},
                  "decode 'Zg' phải hợp lệ");
            continue;
        }
        check(!base64url_decode(input, out),
              std::string("phải từ chối decode: ") + input);
        check(!is_valid_base64url(input),
              std::string("is_valid_base64url phải false: ") + input);
    }
}

}  // namespace

int main() {
    test_known_vectors();
    test_invalid_inputs();

    std::mt19937 rng(0xC0FFEEu);

    std::vector<std::size_t> sizes;
    for (std::size_t size = 0; size <= 64; ++size) {
        sizes.push_back(size);
    }
    for (std::size_t size : {127u, 128u, 129u, 255u, 256u, 257u, 511u, 512u,
                             513u, 1000u, 4095u, 4096u, 4097u, 10000u}) {
        sizes.push_back(size);
    }

    for (std::size_t size : sizes) {
        Bytes data(size);
        for (std::uint8_t& byte : data) {
            byte = static_cast<std::uint8_t>(rng() & 0xFFu);
        }
        check_against_system_base64(data, rng, "size=" + std::to_string(size));
    }

    if (g_failures != 0) {
        std::cerr << g_failures << " kiểm tra thất bại\n";
        return 1;
    }
    std::cout << "OK: tất cả kiểm tra base64url đều khớp với /usr/bin/base64\n";
    return 0;
}
