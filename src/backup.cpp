#include "backup.hpp"

#include "common.hpp"

#include <boost/nowide/fstream.hpp>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include <stdexcept>

namespace {
namespace fs = boost::filesystem;

bool same_part(const fs::path& a, const fs::path& b) {
#ifdef _WIN32
  const auto left = a.wstring(), right = b.wstring();
  return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
#else
  return a == b;
#endif
}

bool inside(const fs::path& path, const fs::path& root) {
  auto part = path.begin();
  for (auto base = root.begin(); base != root.end(); ++base, ++part) {
    if (part == path.end() || !same_part(*part, *base)) return false;
  }
  return true;
}
}  // namespace

fs::path backup_root(const fs::path& path) {
  require(fs::is_directory(path), "Backup path is not a directory: " + path_text(path));
  return fs::canonical(path);
}

fs::path prepare_output(const fs::path& output, const fs::path& backup) {
  const auto root = fs::weakly_canonical(output);
  require(!inside(root, backup) && !inside(backup, root), "Output and backup directories must not overlap");
  return root;
}

fs::path output_path(const fs::path& source, const fs::path& backup, const fs::path& output) {
  const auto destination = output / source.lexically_relative(backup);
  require(!inside(fs::weakly_canonical(destination.parent_path()), backup),
          "Output path must not point into the backup directory");
  return destination;
}

void walk_backup(const fs::path& root, const FileVisitor& visit) {
  for (fs::recursive_directory_iterator it(root), end; it != end; ++it) {
    if (!fs::is_regular_file(it->symlink_status())) continue;
    const auto path = it->path();
    try {
      boost::nowide::ifstream input(path, std::ios::binary);
      require(static_cast<bool>(input), "Cannot open file");
      FileInfo info;
      if (inspect(input, info)) visit(path, input, info);
    } catch (const std::exception& error) {
      throw std::runtime_error(path_text(path) + ": " + error.what());
    }
  }
}
