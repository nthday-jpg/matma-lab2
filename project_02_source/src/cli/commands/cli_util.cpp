#include "cli/commands/cli_util.hpp"

#include "common/base64.hpp"
#include "common/dto.hpp"

#include <climits>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>

#ifndef _WIN32
#include <termios.h>
#include <unistd.h>
#else
#include <conio.h>
#endif

namespace cli
{
bool Args::has(const std::string& name) const
{
  return options.find(name) != options.end();
}

std::string Args::get(const std::string& name, const std::string& fallback) const
{
  auto it = options.find(name);
  return it != options.end() ? it->second : fallback;
}

std::string env_value(const char* name)
{
  const char* value = std::getenv(name);
  return value != nullptr ? std::string(value) : std::string();
}

void print_usage()
{
  std::cout
      << "Usage:\n"
      << "  noteapp register <username> [--server <url>]\n"
      << "  noteapp login <username> [--server <url>]\n"
      << "  noteapp add <file> [--id <id>] [--server <url>]\n"
      << "  noteapp list [--server <url>]\n"
      << "  noteapp get <id> --out <file> [--server <url>]\n"
      << "  noteapp delete <id> [--server <url>]\n"
      << "  noteapp share <id> --to <user> --ttl <duration> [--max-views N] [--server <url>]\n"
      << "  noteapp open <url> --out <file> [--server <url>]\n"
      << "  noteapp revoke <share_id> [--server <url>]\n";
}

bool parse_args(int argc, char** argv, int start, const std::set<std::string>& value_options,
                Args& out, std::string& err)
{
  for (int i = start; i < argc; ++i)
  {
    std::string arg = argv[i];
    if (arg.rfind("--", 0) == 0 && arg.size() > 2)
    {
      std::string name = arg.substr(2);
      std::string value;
      const std::size_t eq = name.find('=');
      if (eq != std::string::npos)
      {
        value = name.substr(eq + 1);
        name = name.substr(0, eq);
      }
      if (value_options.find(name) == value_options.end())
      {
        err = "unknown option --" + name;
        return false;
      }
      if (eq == std::string::npos)
      {
        if (i + 1 >= argc)
        {
          err = "missing value for --" + name;
          return false;
        }
        value = argv[++i];
      }
      out.options[name] = value;
    }
    else
    {
      out.positional.push_back(arg);
    }
  }
  return true;
}

bool read_password(std::string& password, std::string& err)
{
  const char* env = std::getenv("NOTEAPP_PASSWORD");
  if (env != nullptr)
  {
    password = env;
    if (password.empty())
    {
      err = "NOTEAPP_PASSWORD is empty";
      return false;
    }
    return true;
  }

  std::cerr << "Password: " << std::flush;
#ifdef _WIN32
  password.clear();
  int ch = 0;
  while ((ch = _getch()) != '\r' && ch != '\n')
  {
    if (ch == '\b' || ch == 127)
    {
      if (!password.empty())
        password.pop_back();
      continue;
    }
    if (ch == 3)
      std::exit(1);
    if (ch != 0 && ch != 224)
      password.push_back(static_cast<char>(ch));
  }
  std::cerr << '\n';
#else
  const bool is_tty = ::isatty(STDIN_FILENO) == 1;
  termios old_term{};
  bool echo_disabled = false;
  if (is_tty && ::tcgetattr(STDIN_FILENO, &old_term) == 0)
  {
    termios quiet = old_term;
    quiet.c_lflag &= static_cast<tcflag_t>(~ECHO);
    if (::tcsetattr(STDIN_FILENO, TCSANOW, &quiet) == 0)
      echo_disabled = true;
  }
  std::getline(std::cin, password);
  if (echo_disabled)
    ::tcsetattr(STDIN_FILENO, TCSANOW, &old_term);
  std::cerr << '\n';
#endif
  if (password.empty())
  {
    err = "password is empty";
    return false;
  }
  return true;
}

void zero_string(std::string& s)
{
  if (!s.empty())
    secure_zero(s.data(), s.size());
  s.clear();
}

void zero_bytes(Bytes& b)
{
  if (!b.empty())
    secure_zero(b.data(), b.size());
  b.clear();
}

bool random_into(std::uint8_t* out, std::size_t len)
{
  return random_bytes(out, len);
}

bool random_key_checked(Key32& key)
{
  if (!random_into(key.data(), key.size()))
  {
    secure_zero(key.data(), key.size());
    return false;
  }
  return true;
}

bool decode_exact(std::string_view text, std::size_t expected, Bytes& out)
{
  return base64_decode(text, out) && out.size() == expected;
}

bool valid_hex_id(const std::string& id)
{
  if (id.size() != 32)
    return false;
  for (char c : id)
  {
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
      return false;
  }
  return true;
}

bool read_file(const std::string& path, Bytes& out, std::string& err)
{
  std::ifstream in(path, std::ios::binary | std::ios::ate);
  if (!in)
  {
    err = "cannot open input file: " + path;
    return false;
  }
  const std::streamoff size = in.tellg();
  if (size < 0)
  {
    err = "cannot read input file: " + path;
    return false;
  }
  if (static_cast<std::uint64_t>(size) > MAX_CIPHERTEXT_LEN - GCM_TAG_LEN)
  {
    err = "input file is too large (max 10 MiB)";
    return false;
  }
  in.seekg(0, std::ios::beg);
  out.resize(static_cast<std::size_t>(size));
  if (!out.empty() && !in.read(reinterpret_cast<char*>(out.data()), size))
  {
    err = "cannot read input file: " + path;
    zero_bytes(out);
    return false;
  }
  return true;
}

bool write_file(const std::string& path, const Bytes& data, std::string& err)
{
  std::error_code ec;
  const std::filesystem::path p(path);
  if (p.has_parent_path())
    std::filesystem::create_directories(p.parent_path(), ec);
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out)
  {
    err = "cannot open output file: " + path;
    return false;
  }
  if (!data.empty())
    out.write(reinterpret_cast<const char*>(data.data()),
              static_cast<std::streamsize>(data.size()));
  out.flush();
  if (!out)
  {
    err = "cannot write output file: " + path;
    return false;
  }
  return true;
}

std::string resolve_server(const Args& args, const State* loaded_state)
{
  if (args.has("server") && !args.get("server").empty())
    return args.get("server");
  const std::string env_server = env_value("NOTEAPP_SERVER");
  if (!env_server.empty())
    return env_server;
  if (loaded_state != nullptr && !loaded_state->server_url.empty())
    return loaded_state->server_url;
  State state;
  if (load_state(default_state_path(), state) && !state.server_url.empty())
    return state.server_url;
  return kDefaultServer;
}

std::string format_time(std::int64_t epoch)
{
  std::time_t t = static_cast<std::time_t>(epoch);
  std::tm tm{};
#ifdef _WIN32
  gmtime_s(&tm, &t);
#else
  gmtime_r(&t, &tm);
#endif
  char buf[32];
  if (std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S UTC", &tm) == 0)
    return std::to_string(epoch);
  return buf;
}

bool extract_share_id(const std::string& input, std::string& out, std::string& err)
{
  std::string s = input;
  const std::size_t cut = s.find_first_of("?#");
  if (cut != std::string::npos)
    s = s.substr(0, cut);
  const std::size_t marker = s.find("/s/");
  if (marker != std::string::npos)
    s = s.substr(marker + 3);
  while (!s.empty() && s.back() == '/')
    s.pop_back();
  const std::size_t slash = s.find('/');
  if (slash != std::string::npos)
    s = s.substr(0, slash);
  if (!valid_hex_id(s))
  {
    err = "invalid share url/id: " + input;
    return false;
  }
  out = s;
  return true;
}

bool parse_ttl(const std::string& text, std::int64_t& out_seconds, std::string& err)
{
  if (text.size() < 2)
  {
    err = "invalid --ttl (expected e.g. 10m, 2h, 1d)";
    return false;
  }
  const char unit = text.back();
  const std::string number = text.substr(0, text.size() - 1);
  if (number.empty())
  {
    err = "invalid --ttl (expected e.g. 10m, 2h, 1d)";
    return false;
  }
  std::int64_t value = 0;
  for (char c : number)
  {
    if (c < '0' || c > '9')
    {
      err = "invalid --ttl (expected e.g. 10m, 2h, 1d)";
      return false;
    }
    const int digit = c - '0';
    if (value > (LLONG_MAX - digit) / 10)
    {
      err = "--ttl is too large";
      return false;
    }
    value = value * 10 + digit;
  }
  if (value <= 0)
  {
    err = "--ttl must be positive";
    return false;
  }

  std::int64_t multiplier = 0;
  switch (unit)
  {
  case 's':
    multiplier = 1;
    break;
  case 'm':
    multiplier = 60;
    break;
  case 'h':
    multiplier = 3600;
    break;
  case 'd':
    multiplier = 86400;
    break;
  default:
    err = "invalid --ttl unit (use s, m, h or d)";
    return false;
  }
  if (value > LLONG_MAX / multiplier)
  {
    err = "--ttl is too large";
    return false;
  }
  out_seconds = value * multiplier;
  return true;
}

bool parse_max_views(const std::string& text, std::int64_t& out, std::string& err)
{
  if (text.empty())
  {
    err = "invalid --max-views";
    return false;
  }
  std::int64_t value = 0;
  for (char c : text)
  {
    if (c < '0' || c > '9')
    {
      err = "invalid --max-views";
      return false;
    }
    const int digit = c - '0';
    if (value > (LLONG_MAX - digit) / 10)
    {
      err = "invalid --max-views";
      return false;
    }
    value = value * 10 + digit;
  }
  if (value < 1 || value > 1000)
  {
    err = "--max-views must be between 1 and 1000";
    return false;
  }
  out = value;
  return true;
}

bool load_logged_in_state(State& state, std::string& err)
{
  if (!load_state(default_state_path(), state) || state.token.empty())
  {
    err = "not logged in; run 'noteapp login <username>' first";
    return false;
  }
  return true;
}
}  // namespace cli
