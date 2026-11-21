#pragma once

#include <boost/filesystem.hpp>

#include <string>

std::string path_text(const boost::filesystem::path& path);
void require(bool condition, const std::string& message);
