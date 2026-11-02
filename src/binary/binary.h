#pragma once
#include "binary/node.h"
#include "common.h"  // wa::Bytes
#include "wa_error.h"

namespace wa::binary {

// Ported from Baileys/src/WABinary/encode.ts and decode.ts.
// Output starts with a single 0x00 byte (uncompressed flag). A node without a tag is a
// precondition violation (throws).
[[nodiscard]] Bytes encodeBinaryNode(const BinaryNode& node);

// Reads the leading flag byte; if the compressed bit (0x02) is set the rest of
// the frame is zlib-inflated first (WA compresses larger post-login stanzas).
// Malformed data (it comes off the wire) is an error 400.
[[nodiscard]] Result<BinaryNode> decodeBinaryNode(const Bytes& data);

}  // namespace wa::binary
