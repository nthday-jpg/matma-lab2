#pragma once

#include "crypto/crypto.hpp"
#include "cli/state.hpp"

#include <json.hpp>

#include <string>
#include <string_view>

namespace cli
{
constexpr const char* kWrapMasterAad = "noteapp:wrap:master";
constexpr const char* kWrapPrivAad = "noteapp:wrap:priv";
constexpr const char* kShareHkdfInfo = "noteapp:share:v1";

bool unwrap_from_state(const State& state, const std::string& password,
                       const std::string& wrapped_b64, std::string_view aad, Key32& out_key,
                       std::string& err);

bool decrypt_note_json(const nlohmann::json& body, const std::string& note_id, const Key32& master,
                       Bytes& out_plaintext, std::string& err);
}  // namespace cli
