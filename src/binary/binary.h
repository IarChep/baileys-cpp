#pragma once
#include "binary/node.h"
#include "common.h"  // wa::Bytes

namespace wa::binary {

// Ported from Baileys/src/WABinary/encode.ts and decode.ts.
// Output starts with a single 0x00 byte (uncompressed flag).
[[nodiscard]] Bytes encodeBinaryNode(const BinaryNode& node);

// Reads the leading flag byte; if the compressed bit (0x02) is set the rest of
// the frame is zlib-inflated first (WA compresses larger post-login stanzas).
[[nodiscard]] BinaryNode decodeBinaryNode(const Bytes& data);

}  // namespace wa::binary
