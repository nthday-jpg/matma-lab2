#pragma once

#include "cli/commands/cli_util.hpp"

#include <string>

namespace cli
{
// Auth commands (commands_auth.cpp)
int cmd_register(const Args& args, const std::string& server, std::string& err);
int cmd_login(const Args& args, const std::string& server, std::string& err);

// Note commands (commands_notes.cpp)
int cmd_add(const Args& args, const std::string& server, std::string& err);
int cmd_list(const Args& args, const std::string& server, std::string& err);
int cmd_get(const Args& args, const std::string& server, std::string& err);
int cmd_delete(const Args& args, const std::string& server, std::string& err);

// Share commands (commands_share.cpp)
int cmd_share(const Args& args, const std::string& server, std::string& err);
int cmd_open(const Args& args, const std::string& server, std::string& err);
int cmd_revoke(const Args& args, const std::string& server, std::string& err);
}  // namespace cli
