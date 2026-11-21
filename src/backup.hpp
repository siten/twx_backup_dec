#pragma once

#include "common.hpp"
#include "container.hpp"

#include <functional>
#include <istream>

// The stream remains open and seekable for the duration of the callback.
using FileVisitor = std::function<void(const boost::filesystem::path&, std::istream&, const FileInfo&)>;

boost::filesystem::path backup_root(const boost::filesystem::path& path);
boost::filesystem::path prepare_output(const boost::filesystem::path& output,
                                       const boost::filesystem::path& backup);
boost::filesystem::path output_path(const boost::filesystem::path& source,
                                    const boost::filesystem::path& backup,
                                    const boost::filesystem::path& output);
void walk_backup(const boost::filesystem::path& root, const FileVisitor& visit);
