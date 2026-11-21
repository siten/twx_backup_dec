#include "container.hpp"

#include "common.hpp"
#include "crypto.hpp"

#include <cstring>
#include <string>

namespace {

constexpr std::uint8_t kHeadMagic[] = {0x52, 0x4d, 0x46, 0x48, 0xcc, 0x9d, 0x3d, 0x60};
constexpr std::uint8_t kTailMagic[] = {0x52, 0x4d, 0x46, 0x54, 0xa7, 0x26, 0xb7, 0x33};

std::uint16_t read_u16(const std::uint8_t* p) {
  return static_cast<std::uint16_t>(p[0] | (p[1] << 8));
}

std::uint64_t read_u64(const std::uint8_t* p) {
  std::uint64_t value = 0;
  for (int i = 0; i < 8; ++i) value |= static_cast<std::uint64_t>(p[i]) << (8 * i);
  return value;
}
}  // namespace

bool inspect(std::istream& input, FileInfo& info) {
  std::array<std::uint8_t, kBlock> head{}, tail{};
  input.read(reinterpret_cast<char*>(head.data()), sizeof(kHeadMagic));
  if (input.gcount() != static_cast<std::streamsize>(sizeof(kHeadMagic))) {
    require(!input.bad(), "Failed to read file");
    return false;
  }
  if (std::memcmp(head.data(), kHeadMagic, sizeof(kHeadMagic)) != 0) return false;

  input.seekg(0, std::ios::end);
  const auto size = input.tellg();
  require(size >= static_cast<std::streamoff>(2 * kBlock), "RMFH file is shorter than 256 bytes or cannot be read");
  input.seekg(0);
  input.read(reinterpret_cast<char*>(head.data()), head.size());
  input.seekg(size - static_cast<std::streamoff>(kBlock));
  input.read(reinterpret_cast<char*>(tail.data()), tail.size());
  require(static_cast<bool>(input), "Failed to read RMFH header or tail");
  require(std::memcmp(tail.data(), kTailMagic, sizeof(kTailMagic)) == 0, "Invalid RMFT tail magic");

  info.version = read_u16(head.data() + 8);
  info.algorithm_id = head[10];
  info.key_id = read_u64(head.data() + 11);
  info.file_size = static_cast<std::uint64_t>(size);
  std::memcpy(info.iv.data(), head.data() + 19, info.iv.size());
  std::memcpy(info.tag.data(), tail.data() + 10, info.tag.size());
  require(info.version == 1 || info.version == 2, "Unsupported header version " + std::to_string(info.version));
  require(read_u16(tail.data() + 8) == 1, "Unsupported tail version");
  algorithm(info.algorithm_id);
  return true;
}
