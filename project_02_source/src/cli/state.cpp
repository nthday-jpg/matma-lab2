#include "state.hpp"

// TODO(B): đọc/ghi JSON state theo docs/api.md §4, tạo thư mục cha nếu chưa có.

std::string default_state_path() { return ".noteapp/state.json"; }

bool load_state(const std::string&, State&) { return false; }

bool save_state(const std::string&, const State&) { return false; }
