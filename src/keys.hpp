#pragma once

#include "common.hpp"

#include <cstdint>
#include <unordered_map>
#include <vector>

using Key = std::vector<std::uint8_t>;
using KeyTable = std::unordered_map<std::uint64_t, Key>;

KeyTable load_keys(const boost::filesystem::path& path);
