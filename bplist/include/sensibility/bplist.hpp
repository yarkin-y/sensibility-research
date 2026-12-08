#pragma once

#include "sensibility/json.hpp"

#include <cstdint>
#include <filesystem>
#include <span>

namespace sensibility::logicx {

JsonValue parse_bplist(std::span<const uint8_t> bytes);
JsonValue parse_bplist_file(const std::filesystem::path& path);

} // namespace sensibility::logicx
