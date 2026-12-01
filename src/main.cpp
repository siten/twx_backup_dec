#include "commands.hpp"

#include <spdlog/spdlog.h>

#include <iostream>
#include <exception>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#endif

namespace {

void init_log() {
#ifdef _WIN32
  SetConsoleOutputCP(CP_UTF8);
  SetConsoleCP(CP_UTF8);
#endif
  spdlog::set_pattern("%Y-%m-%d %H:%M:%S.%e [%^%l%$] %v");
  spdlog::flush_on(spdlog::level::warn);
}

void print_usage() {
  std::cout
      << "Usage:\n"
      << "  twx_backup_dec scan <backup_dir>\n"
      << "  twx_backup_dec decrypt <backup_dir> <key_file> <output_dir>\n"
      << "\n"
      << "scan     Summarize RMFH files by key, version and algorithm.\n"
      << "decrypt  Decrypt RMFH files into the output directory, preserving relative paths.\n"
      << "Existing output files are not overwritten. The program stops at the first error.\n"
      << "A file whose key is missing is reported as a warning and skipped.\n"
      << "The output and backup directories must not overlap.\n"
      << "\n"
      << "Key file: one entry per line; # starts a comment.\n"
      << "  <key_id> <hex_key>\n"
      << "IDs must be unique, in decimal or hexadecimal with a 0x prefix.\n"
      << "Keys must contain 32 or 64 hex digits (16 or 32 bytes).\n"
      << "Algorithm 1 requires a 16-byte key; algorithm 2 requires 32 bytes.\n"
      << "\n"
      << "Examples:\n"
      << "  1 00112233445566778899aabbccddeeff\n"
      << "  0x8f 00112233445566778899aabbccddeeff\n"
      << "\n"
      << "Output contains raw decrypted data; chat records are not parsed.\n";
  std::cout.flush();
}

std::vector<boost::filesystem::path> arguments(int argc, char** argv) {
  std::vector<boost::filesystem::path> args;
#ifdef _WIN32
  int count = 0;
  LPWSTR* wide = CommandLineToArgvW(GetCommandLineW(), &count);
  if (wide != nullptr) {
    args.reserve(static_cast<std::size_t>(count));
    for (int i = 0; i < count; ++i) {
      args.emplace_back(wide[i]);
    }
    LocalFree(wide);
    return args;
  }
#endif
  args.reserve(static_cast<std::size_t>(argc));
  for (int i = 0; i < argc; ++i) {
    args.emplace_back(argv[i]);
  }
  return args;
}

}  // namespace

int main(int argc, char** argv) {
  init_log();
  try {
    const auto args = arguments(argc, argv);
    if (args.size() < 2) {
      print_usage();
      return 1;
    }
    const auto command = args[1].string();
    if (command == "scan" && args.size() == 3) {
      return scan(args[2]);
    }
    if (command == "decrypt" && args.size() == 5) {
      return decrypt(args[2], args[3], args[4]);
    }
    print_usage();
    return 1;
  } catch (const std::exception& error) {
    spdlog::error("{}", error.what());
    return 1;
  }
}
