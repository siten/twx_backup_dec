#include "crypto.hpp"

#include "common.hpp"
#include "container.hpp"

#include <boost/nowide/fstream.hpp>

#include <algorithm>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
namespace fs = boost::filesystem;

const Algorithm kAlgorithms[] = {
    {1, "AES-128-GCM", 16, EVP_aes_128_gcm},
    {2, "AES-256-GCM", 32, EVP_aes_256_gcm},
};

// The temporary file is removed unless decryption and authentication succeed.
struct TemporaryFile {
  fs::path path;
  ~TemporaryFile() {
    if (!path.empty()) {
      boost::system::error_code ignored;
      fs::remove(path, ignored);
    }
  }
};
}  // namespace

const Algorithm& algorithm(std::uint8_t id) {
  for (const auto& item : kAlgorithms) {
    if (item.id == id) return item;
  }
  throw std::runtime_error("Unsupported algorithm ID " + std::to_string(id));
}

bool supported_key_size(std::size_t size) {
  for (const auto& item : kAlgorithms) {
    if (item.key_size == size) return true;
  }
  return false;
}

void decrypt_file(std::istream& input, const FileInfo& info, const Key& key, const fs::path& destination) {
  const auto& selected = algorithm(info.algorithm_id);
  require(key.size() == selected.key_size, "Key length does not match algorithm");
  require(!fs::exists(fs::symlink_status(destination)), "Output already exists; refusing to overwrite: " + path_text(destination));

  const auto temp_path = destination.parent_path() / fs::unique_path("%%%%%%%%-%%%%%%%%-%%%%%%%%.partial");
  require(!fs::exists(fs::symlink_status(temp_path)), "Temporary file already exists: " + path_text(temp_path));
  TemporaryFile temp{temp_path};
  boost::nowide::ofstream output(temp.path, std::ios::binary);
  require(static_cast<bool>(output), "Cannot create temporary file: " + path_text(temp.path));
  std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
  require(static_cast<bool>(ctx), "Cannot create decryption context");
  require(EVP_DecryptInit_ex(ctx.get(), selected.cipher(), nullptr, nullptr, nullptr) == 1 &&
          EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, kIvLen, nullptr) == 1 &&
          EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), info.iv.data()) == 1, "Failed to initialize AES-GCM");

  input.seekg(kBlock);
  std::vector<std::uint8_t> encrypted(1 << 20), plaintext(encrypted.size() + EVP_MAX_BLOCK_LENGTH);
  auto remaining = info.file_size - 2 * kBlock;
  while (remaining > 0) {
    const auto chunk = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, encrypted.size()));
    input.read(reinterpret_cast<char*>(encrypted.data()), static_cast<std::streamsize>(chunk));
    require(static_cast<bool>(input), "Failed to read ciphertext");
    int produced = 0;
    require(EVP_DecryptUpdate(ctx.get(), plaintext.data(), &produced, encrypted.data(), static_cast<int>(chunk)) == 1,
            "Failed to decrypt data");
    output.write(reinterpret_cast<const char*>(plaintext.data()), produced);
    require(static_cast<bool>(output), "Failed to write output");
    remaining -= chunk;
  }
  auto tag = info.tag;
  require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, kTagLen, tag.data()) == 1, "Failed to set GCM tag");
  int produced = 0;
  require(EVP_DecryptFinal_ex(ctx.get(), plaintext.data(), &produced) == 1, "GCM tag verification failed");
  output.write(reinterpret_cast<const char*>(plaintext.data()), produced);
  output.close();
  require(static_cast<bool>(output), "Failed to write output");
  require(!fs::exists(fs::symlink_status(destination)), "Output already exists; refusing to overwrite: " + path_text(destination));
  fs::rename(temp.path, destination);
  temp.path.clear();
}
