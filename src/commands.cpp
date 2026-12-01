#include "commands.hpp"

#include "backup.hpp"
#include "common.hpp"
#include "crypto.hpp"
#include "keys.hpp"

#include <fmt/format.h>
#include <spdlog/spdlog.h>

#include <cstdint>
#include <iostream>
#include <map>
#include <set>

namespace {
namespace fs = boost::filesystem;

struct GroupKey {
  std::uint64_t key_id;
  std::uint16_t version;
  std::uint8_t algorithm_id;

  bool operator<(const GroupKey& other) const {
    if (key_id != other.key_id) return key_id < other.key_id;
    if (version != other.version) return version < other.version;
    return algorithm_id < other.algorithm_id;
  }
};

struct GroupTotals {
  std::uint64_t file_count = 0;
  std::uint64_t total_bytes = 0;
};
}  // namespace

int scan(const fs::path& backup_dir) {
  const auto root = backup_root(backup_dir);
  std::map<GroupKey, GroupTotals> groups;
  std::set<std::uint64_t> keys;
  std::uint64_t count = 0;
  walk_backup(root, [&](const fs::path&, std::istream&, const FileInfo& info) {
    auto& totals = groups[{info.key_id, info.version, info.algorithm_id}];
    ++totals.file_count;
    totals.total_bytes += info.file_size;
    keys.insert(info.key_id);
    ++count;
  });
  std::cout << fmt::format("{:<8} {:<12} {:<6} {:<9} {:<14} {:<8} {:<8} {}\n", "key_id", "key_id-hex",
                           "ver", "algo-id", "algo", "keylen", "files", "bytes");
  for (const auto& [group, totals] : groups) {
    const auto& selected = algorithm(group.algorithm_id);
    std::cout << fmt::format("{:<8} {:<12} {:<6} {:<9} {:<14} {:<8} {:<8} {}\n", group.key_id,
                             fmt::format("0x{:x}", group.key_id), group.version, static_cast<int>(selected.id),
                             selected.name, selected.key_size, totals.file_count, totals.total_bytes);
  }
  std::cout << fmt::format("Encrypted files: {}, keys: {}\n", count, keys.size());
  return 0;
}

int decrypt(const fs::path& backup_dir, const fs::path& key_file, const fs::path& output_dir) {
  const auto root = backup_root(backup_dir);
  const auto output = prepare_output(output_dir, root);
  const auto keys = load_keys(key_file);
  fs::create_directories(output);
  std::uint64_t count = 0;
  std::uint64_t skipped = 0;
  walk_backup(root, [&](const fs::path& path, std::istream& input, const FileInfo& info) {
    const auto key = keys.find(info.key_id);
    if (key == keys.end()) {
      spdlog::warn("{}: Missing key {} (0x{:x})", path_text(path), info.key_id, info.key_id);
      ++skipped;
      return;
    }
    const auto destination = output_path(path, root, output);
    fs::create_directories(destination.parent_path());
    decrypt_file(input, info, key->second, destination);
    ++count;
  });
  std::cout << fmt::format("Decrypted files: {}, skipped missing keys: {}\n", count, skipped);
  return 0;
}
