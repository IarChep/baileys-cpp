#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace wa {
using Bytes = std::vector<uint8_t>;

std::string base64Encode(const Bytes& data);
Bytes base64Decode(const std::string& s);
std::string base64UrlEncode(const Bytes& data);  // for the ?ED= routing param
std::string toHex(const Bytes& data);
Bytes fromHex(const std::string& hex);

// Integers from text without exceptions (std::from_chars), read like
// std::stoll and JavaScript's parseInt: leading whitespace and a sign are
// skipped, reading stops at the first non-digit ("12px" -> 12). nullopt
// when there is no digit or the value does not fit. parseUint rejects '-'.
[[nodiscard]] std::optional<int64_t> parseInt(std::string_view text, int base = 10);
[[nodiscard]] std::optional<uint64_t> parseUint(std::string_view text, int base = 10);
}  // namespace wa
