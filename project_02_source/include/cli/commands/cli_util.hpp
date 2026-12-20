#pragma once

#include "crypto/crypto.hpp"
#include "cli/state.hpp"

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace cli
{
constexpr const char* kDefaultServer = "http://127.0.0.1:8080";

struct Args
{
  std::vector<std::string> positional;
  std::map<std::string, std::string> options;

  bool has(const std::string& name) const;
  std::string get(const std::string& name, const std::string& fallback = "") const;
};

std::string env_value(const char* name);

void print_usage();
bool parse_args(int argc, char** argv, int start, const std::set<std::string>& value_options,
                Args& out, std::string& err);
bool read_password(std::string& password, std::string& err);

void zero_string(std::string& s);
void zero_bytes(Bytes& b);
bool random_into(std::uint8_t* out, std::size_t len);
bool random_key_checked(Key32& key);
bool decode_exact(std::string_view text, std::size_t expected, Bytes& out);
bool valid_hex_id(const std::string& id);

bool read_file(const std::string& path, Bytes& out, std::string& err);
bool write_file(const std::string& path, const Bytes& data, std::string& err);
std::string resolve_server(const Args& args, const State* loaded_state = nullptr);
std::string format_time(std::int64_t epoch);

bool extract_share_id(const std::string& input, std::string& out, std::string& err);
bool parse_ttl(const std::string& text, std::int64_t& out_seconds, std::string& err);
bool parse_max_views(const std::string& text, std::int64_t& out, std::string& err);

bool load_logged_in_state(State& state, std::string& err);
}  // namespace cli
