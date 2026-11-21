#include "common.hpp"

#include <boost/nowide/convert.hpp>

#include <stdexcept>

std::string path_text(const boost::filesystem::path& path) {
  return boost::nowide::narrow(path.wstring());
}

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}
