#pragma once

#include "common.hpp"
#include "keys.hpp"

#include <openssl/evp.h>

#include <cstddef>
#include <cstdint>
#include <istream>

struct FileInfo;

// Each supported RMFH algorithm is an AES-GCM variant.
struct Algorithm {
  std::uint8_t id;
  const char* name;
  std::size_t key_size;
  const EVP_CIPHER* (*cipher)();
};

const Algorithm& algorithm(std::uint8_t id);
bool supported_key_size(std::size_t size);
void decrypt_file(std::istream& input, const FileInfo& info, const Key& key,
                  const boost::filesystem::path& destination);
