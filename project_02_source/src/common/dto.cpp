#include "common/dto.hpp"

nlohmann::json error_body(std::string_view code, std::string_view message) {
  return nlohmann::json{{"error",
                         {{"code", std::string(code)}, {"message", std::string(message)}}}};
}
