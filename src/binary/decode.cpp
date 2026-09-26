#include <zlib.h>

#include <stdexcept>
#include <string>

#include "binary/binary.h"
#include "binary/constants.h"
#include "binary/jid.h"

// Ported from Baileys/src/WABinary/decode.ts.
namespace wa::binary {
namespace {

class Decoder {
 public:
  Decoder(const Bytes& buf, size_t start) : buf_(buf), idx_(start) {}

  BinaryNode decodeNode() {
    size_t listSize = readListSize(readByte());
    std::string header = readString(readByte());
    if (listSize == 0 || header.empty()) throw std::runtime_error("invalid node");

    BinaryNode node;
    node.tag = header;

    size_t attributesLength = (listSize - 1) >> 1;
    for (size_t i = 0; i < attributesLength; i++) {
      std::string key = readString(readByte());
      std::string value = readString(readByte());
      node.attrs[key] = value;
    }

    if (listSize % 2 == 0) {
      int tag = readByte();
      if (isListTag(tag)) {
        node.content = readList(tag);
      } else {
        switch (tag) {
          case Tags::Binary8:
            node.content = readBytes(readByte());
            break;
          case Tags::Binary20:
            node.content = readBytes(readInt20());
            break;
          case Tags::Binary32:
            node.content = readBytes(readInt(4));
            break;
          default:
            node.content = readString(tag);
            break;
        }
      }
    }
    return node;
  }

 private:
  const Bytes& buf_;
  size_t idx_;

  void checkEOS(size_t length) {
    if (idx_ + length > buf_.size()) throw std::runtime_error("end of stream");
  }
  uint8_t next() { return buf_[idx_++]; }
  uint8_t readByte() {
    checkEOS(1);
    return next();
  }
  Bytes readBytes(size_t n) {
    checkEOS(n);
    Bytes v(buf_.begin() + idx_, buf_.begin() + idx_ + n);
    idx_ += n;
    return v;
  }
  std::string readStringFromChars(size_t n) {
    Bytes b = readBytes(n);
    return std::string(b.begin(), b.end());
  }
  uint32_t readInt(int n) {  // big-endian
    checkEOS(n);
    uint32_t val = 0;
    for (int i = 0; i < n; i++) {
      int shift = n - 1 - i;
      val |= (uint32_t)next() << (shift * 8);
    }
    return val;
  }
  uint32_t readInt20() {
    checkEOS(3);
    return ((next() & 15u) << 16) + (next() << 8) + next();
  }

  static bool isListTag(int tag) {
    return tag == Tags::ListEmpty || tag == Tags::List8 || tag == Tags::List16;
  }
  size_t readListSize(int tag) {
    switch (tag) {
      case Tags::ListEmpty: return 0;
      case Tags::List8: return readByte();
      case Tags::List16: return readInt(2);
      default: throw std::runtime_error("invalid tag for list size: " + std::to_string(tag));
    }
  }

  static char unpackHex(int value) {
    if (value >= 0 && value < 16) return value < 10 ? '0' + value : 'A' + value - 10;
    throw std::runtime_error("invalid hex: " + std::to_string(value));
  }
  static char unpackNibble(int value) {
    if (value >= 0 && value <= 9) return '0' + value;
    switch (value) {
      case 10: return '-';
      case 11: return '.';
      case 15: return '\0';
      default: throw std::runtime_error("invalid nibble: " + std::to_string(value));
    }
  }
  static char unpackByte(int tag, int value) {
    if (tag == Tags::Nibble8) return unpackNibble(value);
    if (tag == Tags::Hex8) return unpackHex(value);
    throw std::runtime_error("unknown tag: " + std::to_string(tag));
  }

  std::string readPacked8(int tag) {
    int startByte = readByte();
    std::string value;
    for (int i = 0; i < (startByte & 127); i++) {
      int curByte = readByte();
      value += unpackByte(tag, (curByte & 0xf0) >> 4);
      value += unpackByte(tag, curByte & 0x0f);
    }
    if (startByte >> 7 != 0) value = value.substr(0, value.size() - 1);
    return value;
  }

  std::string getTokenDouble(int index1, int index2) {
    if (index1 < 0 || index1 >= (int)kDoubleByteTokens.size())
      throw std::runtime_error("Invalid double token dict (" + std::to_string(index1) + ")");
    const auto& dict = kDoubleByteTokens[index1];
    if (index2 < 0 || index2 >= (int)dict.size())
      throw std::runtime_error("Invalid double token (" + std::to_string(index2) + ")");
    return dict[index2];
  }

  std::string readJidPair() {
    std::string i = readString(readByte());
    std::string j = readString(readByte());
    if (!j.empty()) return i + "@" + j;
    throw std::runtime_error("invalid jid pair: " + i + ", " + j);
  }

  std::string readAdJid() {
    int domainType = readByte();
    int device = readByte();
    std::string user = readString(readByte());
    return jidEncode(user, serverFromDomainType(domainType), device);
  }

  std::string readFbJid() {
    std::string user = readString(readByte());
    int device = readInt(2);
    std::string server = readString(readByte());
    return user + ":" + std::to_string(device) + "@" + server;
  }

  std::string readInteropJid() {
    std::string user = readString(readByte());
    int device = readInt(2);
    int integrator = readInt(2);
    std::string server = "interop";
    size_t before = idx_;
    try {
      server = readString(readByte());
    } catch (const std::exception&) {  // no server string: "interop" (Baileys)
      idx_ = before;
    }
    return std::to_string(integrator) + "-" + user + ":" + std::to_string(device) + "@" + server;
  }

  std::string readString(int tag) {
    if (tag >= 1 && tag < (int)kSingleByteTokens.size()) return kSingleByteTokens[tag];

    switch (tag) {
      case Tags::Dictionary0:
      case Tags::Dictionary1:
      case Tags::Dictionary2:
      case Tags::Dictionary3:
        return getTokenDouble(tag - Tags::Dictionary0, readByte());
      case Tags::ListEmpty: return "";
      case Tags::Binary8: return readStringFromChars(readByte());
      case Tags::Binary20: return readStringFromChars(readInt20());
      case Tags::Binary32: return readStringFromChars(readInt(4));
      case Tags::JidPair: return readJidPair();
      case Tags::FbJid: return readFbJid();
      case Tags::InteropJid: return readInteropJid();
      case Tags::AdJid: return readAdJid();
      case Tags::Hex8:
      case Tags::Nibble8: return readPacked8(tag);
      default: throw std::runtime_error("invalid string with tag: " + std::to_string(tag));
    }
  }

  std::vector<BinaryNode> readList(int tag) {
    std::vector<BinaryNode> items;
    size_t size = readListSize(tag);
    for (size_t i = 0; i < size; i++) items.push_back(decodeNode());
    return items;
  }
};

}  // namespace

// decode.ts decompressingIfRequired: zlib (RFC 1950) inflate of everything
// after the flag byte.
static Bytes inflateFrame(const Bytes& data) {
  z_stream zs{};
  if (inflateInit(&zs) != Z_OK) throw std::runtime_error("inflateInit failed");
  zs.next_in = const_cast<Bytef*>(data.data() + 1);
  zs.avail_in = static_cast<uInt>(data.size() - 1);

  Bytes out;
  uint8_t chunk[16384];
  int ret;
  do {
    zs.next_out = chunk;
    zs.avail_out = sizeof(chunk);
    ret = inflate(&zs, Z_NO_FLUSH);
    if (ret != Z_OK && ret != Z_STREAM_END) {
      inflateEnd(&zs);
      throw std::runtime_error("failed to inflate compressed frame");
    }
    out.insert(out.end(), chunk, chunk + (sizeof(chunk) - zs.avail_out));
  } while (ret != Z_STREAM_END && (zs.avail_in > 0 || zs.avail_out == 0));
  inflateEnd(&zs);
  if (ret != Z_STREAM_END) throw std::runtime_error("truncated compressed frame");
  return out;
}

BinaryNode decodeBinaryNode(const Bytes& data) {
  if (data.empty()) throw std::runtime_error("empty frame");
  if (2 & data[0]) {
    Bytes inflated = inflateFrame(data);
    Decoder dec(inflated, 0);
    return dec.decodeNode();
  }
  // uncompressed: skip the leading flag byte.
  Decoder dec(data, 1);
  return dec.decodeNode();
}

}  // namespace wa::binary
