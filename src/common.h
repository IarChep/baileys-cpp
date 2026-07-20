#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace wa {
using Bytes = std::vector<uint8_t>;

std::string base64Encode(const Bytes& data);
Bytes base64Decode(const std::string& s);
std::string base64UrlEncode(const Bytes& data);  // for the ?ED= routing param
std::string toHex(const Bytes& data);
Bytes fromHex(const std::string& hex);
}  // namespace wa
