#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace wa::binary {

// Ported verbatim from Baileys/src/WABinary/constants.ts (TAGS).
namespace TAGS {
enum : uint8_t {
  LIST_EMPTY = 0,
  DICTIONARY_0 = 236,
  DICTIONARY_1 = 237,
  DICTIONARY_2 = 238,
  DICTIONARY_3 = 239,
  INTEROP_JID = 245,
  FB_JID = 246,
  AD_JID = 247,
  LIST_8 = 248,
  LIST_16 = 249,
  JID_PAIR = 250,
  HEX_8 = 251,
  BINARY_8 = 252,
  BINARY_20 = 253,
  BINARY_32 = 254,
  NIBBLE_8 = 255,
  PACKED_MAX = 127,
};
}  // namespace TAGS

// Wire-order token dictionaries; decoder indexes into these by byte value.
extern const std::vector<std::string> SINGLE_BYTE_TOKENS;                 // 236 entries
extern const std::vector<std::vector<std::string>> DOUBLE_BYTE_TOKENS;    // 4 dicts of 256

}  // namespace wa::binary
