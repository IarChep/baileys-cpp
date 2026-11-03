#pragma once
// Hex literals for the SCTP tests (which link baileys_sctp only, not the
// library's common.cpp).
#include <stdexcept>
#include <string_view>

#include "common.h"

namespace wa::sctp::test {

inline Bytes hex(std::string_view s) {
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::invalid_argument("bad hex");
  };
  if (s.size() % 2) throw std::invalid_argument("odd hex");
  Bytes out(s.size() / 2);
  for (size_t i = 0; i < out.size(); ++i) out[i] = static_cast<uint8_t>(nibble(s[2 * i]) << 4 | nibble(s[2 * i + 1]));
  return out;
}

}  // namespace wa::sctp::test
