#pragma once

// Dispatch các lệnh: register, login, add, list, get, delete, share, open, revoke.
// Trả exit code cho main().
int run_cli(int argc, char** argv);
