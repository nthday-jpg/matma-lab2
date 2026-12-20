#pragma once

#include <string>

// Nội dung state.json — xem docs/api.md §4. Không chứa khóa chưa bọc/password.
struct State {
  std::string server_url = "http://127.0.0.1:8080";
  std::string token;
  std::string username;
  std::string salt_kek;
  std::string wrapped_master;
  std::string wrapped_priv;
};

// NOTEAPP_STATE > .noteapp/state.json (đường dẫn tương đối theo thư mục hiện hành).
std::string default_state_path();
bool load_state(const std::string& path, State& out);
bool save_state(const std::string& path, const State& state);
