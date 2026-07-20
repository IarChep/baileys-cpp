#pragma once
#include "binary/node.h"
#include "common.h"  // wa::Bytes

namespace wa::binary {

// Ported from Baileys/src/WABinary/encode.ts and decode.ts.
// Output starts with a single 0x00 byte (uncompressed flag).
Bytes encodeBinaryNode(const BinaryNode& node);

// Reads the leading flag byte. M1 does not support zlib: if the compressed
// bit (0x02) is set, throws std::runtime_error.
BinaryNode decodeBinaryNode(const Bytes& data);

}  // namespace wa::binary
