#include "cli/commands/commands.hpp"

#include "cli/commands/cli_util.hpp"
#include "cli/commands/handlers.hpp"
#include "cli/state.hpp"

#include <iostream>
#include <set>
#include <string>

int run_cli(int argc, char** argv)
{
  if (argc < 2)
  {
    cli::print_usage();
    return 1;
  }
  const std::string command = argv[1];
  if (command == "-h" || command == "--help" || command == "help")
  {
    cli::print_usage();
    return 0;
  }

  cli::Args args;
  std::string err;
  std::set<std::string> value_options = {"server"};
  if (command == "add")
    value_options.insert("id");
  else if (command == "get" || command == "open")
    value_options.insert("out");
  else if (command == "share")
  {
    value_options.insert("to");
    value_options.insert("ttl");
    value_options.insert("max-views");
  }

  if (!cli::parse_args(argc, argv, 2, value_options, args, err))
  {
    std::cerr << "noteapp: " << err << "\n";
    return 1;
  }

  State loaded_state;
  State* state_ptr = nullptr;
  if (command != "register" && command != "login")
  {
    if (load_state(default_state_path(), loaded_state))
      state_ptr = &loaded_state;
  }
  const std::string server = cli::resolve_server(args, state_ptr);

  int rc = 1;
  if (command == "register")
    rc = cli::cmd_register(args, server, err);
  else if (command == "login")
    rc = cli::cmd_login(args, server, err);
  else if (command == "add")
    rc = cli::cmd_add(args, server, err);
  else if (command == "list")
    rc = cli::cmd_list(args, server, err);
  else if (command == "get")
    rc = cli::cmd_get(args, server, err);
  else if (command == "delete")
    rc = cli::cmd_delete(args, server, err);
  else if (command == "share")
    rc = cli::cmd_share(args, server, err);
  else if (command == "open")
    rc = cli::cmd_open(args, server, err);
  else if (command == "revoke")
    rc = cli::cmd_revoke(args, server, err);
  else
  {
    err = "unknown command: " + command + " (try 'noteapp help')";
    rc = 1;
  }

  if (rc != 0 && !err.empty())
    std::cerr << "noteapp: " << err << "\n";
  return rc;
}
