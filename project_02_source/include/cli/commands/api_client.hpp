#pragma once

#include "cli/state.hpp"

#include <json.hpp>

#include <string>

namespace cli
{
bool api_post(const std::string& server, const std::string& path, const State* state,
              const nlohmann::json& body, nlohmann::json& out, std::string& err);

bool api_get(const std::string& server, const std::string& path, const State& state,
             nlohmann::json& out, std::string& err);

bool api_delete(const std::string& server, const std::string& path, const State& state,
                std::string& err);
}  // namespace cli
