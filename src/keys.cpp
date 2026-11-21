#include "keys.hpp"

#include "common.hpp"
#include "crypto.hpp"

#include <boost/algorithm/hex.hpp>
#include <boost/nowide/fstream.hpp>

#include <iterator>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>

KeyTable load_keys(const boost::filesystem::path& path) {
  boost::nowide::ifstream input(path, std::ios::binary);
  require(static_cast<bool>(input), "Cannot open key file: " + path_text(path));
  KeyTable keys;
  std::string line;
  int line_no = 0;
  while (std::getline(input, line)) {
    ++line_no;
    if (line_no == 1 && line.compare(0, 3, "\xef\xbb\xbf") == 0) line.erase(0, 3);
    line = line.substr(0, line.find('#'));
    std::istringstream fields(line);
    std::string id_text, hex, extra;
    if (!(fields >> id_text)) continue;
    const auto where = "Key file line " + std::to_string(line_no) + ": ";
    require(static_cast<bool>(fields >> hex) && !(fields >> extra), where + "expected key_id and hex_key");
    require(id_text[0] != '-' && id_text[0] != '+', where + "key ID cannot have a sign");
    std::size_t end = 0;
    std::uint64_t id;
    try {
      const int base = id_text.size() > 2 && id_text[0] == '0' && (id_text[1] == 'x' || id_text[1] == 'X') ? 16 : 10;
      id = std::stoull(id_text, &end, base);
    } catch (const std::exception&) {
      throw std::runtime_error(where + "invalid key ID: " + id_text);
    }
    require(end == id_text.size(), where + "invalid key ID: " + id_text);
    require(hex.size() % 2 == 0 && supported_key_size(hex.size() / 2), where + "unsupported key length");
    Key key;
    try {
      boost::algorithm::unhex(hex.begin(), hex.end(), std::back_inserter(key));
    } catch (const boost::algorithm::hex_decode_error&) {
      throw std::runtime_error(where + "key contains non-hexadecimal characters");
    }
    require(keys.emplace(id, std::move(key)).second, where + "duplicate key ID");
  }
  require(!input.bad(), "Failed to read key file: " + path_text(path));
  require(!keys.empty(), "Key file contains no keys");
  return keys;
}
