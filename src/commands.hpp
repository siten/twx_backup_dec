#pragma once

#include "common.hpp"

int scan(const boost::filesystem::path& backup_dir);
int decrypt(const boost::filesystem::path& backup_dir,
            const boost::filesystem::path& key_file,
            const boost::filesystem::path& output_dir);
