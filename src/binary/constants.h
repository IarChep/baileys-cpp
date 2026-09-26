#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace wa::binary {

// Ported verbatim from Baileys/src/WABinary/constants.ts (TAGS).
namespace Tags {
enum : uint8_t {
  ListEmpty = 0,
  Dictionary0 = 236,
  Dictionary1 = 237,
  Dictionary2 = 238,
  Dictionary3 = 239,
  InteropJid = 245,
  FbJid = 246,
  AdJid = 247,
  List8 = 248,
  List16 = 249,
  JidPair = 250,
  Hex8 = 251,
  Binary8 = 252,
  Binary20 = 253,
  Binary32 = 254,
  Nibble8 = 255,
  PackedMax = 127,
};
}  // namespace Tags

// Wire-order token dictionaries; decoder indexes into these by byte value.
extern const std::vector<std::string> kSingleByteTokens;                 // 236 entries
extern const std::vector<std::vector<std::string>> kDoubleByteTokens;    // 4 dicts of 256

}  // namespace wa::binary
