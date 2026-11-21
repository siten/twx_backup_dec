#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <istream>

// RMFH: 128-byte header, AES-GCM ciphertext without AAD, 128-byte tail.
// Header: magic at 0 (8 bytes), version at 8 (2), algorithm at 10 (1),
//         key ID at 11 (8), IV at 19 (12). Remaining bytes are reserved.
// Tail:   magic at 0 (8), version at 8 (2), authentication tag at 10 (16).
// Integer fields are little-endian; plaintext is not interpreted here.
constexpr std::size_t kBlock = 128;
constexpr std::size_t kIvLen = 12;
constexpr std::size_t kTagLen = 16;

struct FileInfo {
  std::uint16_t version = 0;
  std::uint8_t algorithm_id = 0;
  std::uint64_t key_id = 0;
  std::array<std::uint8_t, kIvLen> iv{};
  std::array<std::uint8_t, kTagLen> tag{};
  std::uint64_t file_size = 0;
};

// Returns false for non-RMFH files; malformed or unsupported containers throw.
bool inspect(std::istream& input, FileInfo& info);
