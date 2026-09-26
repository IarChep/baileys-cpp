#include <cmath>
#include <map>
#include <stdexcept>
#include <string>

#include "binary/binary.h"
#include "binary/constants.h"
#include "binary/jid.h"

// Ported from Baileys/src/WABinary/encode.ts.
namespace wa::binary {
namespace {

struct TokenRef {
  int dict = -1;  // -1 = single-byte token, else double-byte dict 0..3
  int index = 0;
};

// Reverse of the Task-5 token tables (see constants.ts TOKEN_MAP build).
const std::map<std::string, TokenRef>& tokenMap() {
  static const std::map<std::string, TokenRef> m = [] {
    std::map<std::string, TokenRef> out;
    for (int i = 0; i < static_cast<int>(kSingleByteTokens.size()); i++) {
      out[kSingleByteTokens[i]] = TokenRef{-1, i};
    }
    for (int d = 0; d < static_cast<int>(kDoubleByteTokens.size()); d++) {
      for (int j = 0; j < static_cast<int>(kDoubleByteTokens[d].size()); j++) {
        out[kDoubleByteTokens[d][j]] = TokenRef{d, j};
      }
    }
    return out;
  }();
  return m;
}

class Encoder {
 public:
  explicit Encoder(Bytes& buffer) : buf_(buffer) {}

  void encodeNode(const BinaryNode& node) {
    if (node.tag.empty()) throw std::runtime_error("Invalid node: tag cannot be undefined");

    // Only string attrs are valid (attrs map is already string->string).
    const size_t nAttrs = node.attrs.size();
    const bool hasContent = !std::holds_alternative<std::monostate>(node.content);
    writeListStart(2 * nAttrs + 1 + (hasContent ? 1 : 0));
    writeString(node.tag);

    for (const auto& [k, v] : node.attrs) {
      writeString(k);
      writeString(v);
    }

    if (auto* s = std::get_if<std::string>(&node.content)) {
      writeString(*s);
    } else if (auto* b = std::get_if<Bytes>(&node.content)) {
      writeByteLength(b->size());
      pushBytes(*b);
    } else if (auto* kids = std::get_if<std::vector<BinaryNode>>(&node.content)) {
      writeListStart(kids->size());
      for (const auto& child : *kids) encodeNode(child);
    }
    // std::monostate: no content, nothing to write.
  }

 private:
  Bytes& buf_;

  void pushByte(int v) { buf_.push_back(static_cast<uint8_t>(v & 0xff)); }
  void pushBytes(const Bytes& bytes) {
    for (uint8_t b : bytes) buf_.push_back(b);
  }
  void pushStrBytes(const std::string& s) {
    for (char c : s) buf_.push_back(static_cast<uint8_t>(c));
  }

  void pushInt(uint64_t value, int n) {  // big-endian
    for (int i = 0; i < n; i++) {
      int shift = n - 1 - i;
      pushByte(static_cast<int>((value >> (shift * 8)) & 0xff));
    }
  }
  void pushInt16(int value) {
    pushByte((value >> 8) & 0xff);
    pushByte(value & 0xff);
  }
  void pushInt20(int value) {
    pushByte((value >> 16) & 0x0f);
    pushByte((value >> 8) & 0xff);
    pushByte(value & 0xff);
  }

  void writeByteLength(size_t length) {
    if (length >= (1u << 20)) {
      pushByte(Tags::Binary32);
      pushInt(length, 4);
    } else if (length >= 256) {
      pushByte(Tags::Binary20);
      pushInt20(static_cast<int>(length));
    } else {
      pushByte(Tags::Binary8);
      pushByte(static_cast<int>(length));
    }
  }

  void writeStringRaw(const std::string& str) {
    writeByteLength(str.size());
    pushStrBytes(str);
  }

  void writeListStart(size_t listSize) {
    if (listSize == 0) {
      pushByte(Tags::ListEmpty);
    } else if (listSize < 256) {
      pushByte(Tags::List8);
      pushByte(static_cast<int>(listSize));
    } else {
      pushByte(Tags::List16);
      pushInt16(static_cast<int>(listSize));
    }
  }

  static int packNibble(char c) {
    switch (c) {
      case '-': return 10;
      case '.': return 11;
      case '\0': return 15;
      default:
        if (c >= '0' && c <= '9') return c - '0';
        throw std::runtime_error(std::string("invalid byte for nibble \"") + c + "\"");
    }
  }
  static int packHex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return 10 + c - 'A';
    if (c >= 'a' && c <= 'f') return 10 + c - 'a';
    if (c == '\0') return 15;
    throw std::runtime_error(std::string("Invalid hex char \"") + c + "\"");
  }

  void writePackedBytes(const std::string& str, bool nibble) {
    if (static_cast<int>(str.size()) > Tags::PackedMax) throw std::runtime_error("Too many bytes to pack");
    pushByte(nibble ? Tags::Nibble8 : Tags::Hex8);

    int roundedLength = static_cast<int>(std::ceil(static_cast<double>(str.size()) / 2.0));
    if (str.size() % 2 != 0) roundedLength |= 128;
    pushByte(roundedLength);

    auto pack = [&](char c) { return nibble ? packNibble(c) : packHex(c); };
    auto pair = [&](char v1, char v2) { return (pack(v1) << 4) | pack(v2); };

    size_t half = str.size() / 2;
    for (size_t i = 0; i < half; i++) pushByte(pair(str[2 * i], str[2 * i + 1]));
    if (str.size() % 2 != 0) pushByte(pair(str[str.size() - 1], '\0'));
  }

  static bool isNibble(const std::string& s) {
    if (s.empty() || static_cast<int>(s.size()) > Tags::PackedMax) return false;
    for (char c : s) {
      if (!(c >= '0' && c <= '9') && c != '-' && c != '.') return false;
    }
    return true;
  }
  static bool isHex(const std::string& s) {
    if (s.empty() || static_cast<int>(s.size()) > Tags::PackedMax) return false;
    for (char c : s) {
      if (!(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'F')) return false;
    }
    return true;
  }

  void writeJid(const FullJid& jid) {
    if (jid.hasDevice) {
      pushByte(Tags::AdJid);
      pushByte(jid.domainType);
      pushByte(jid.device);
      writeString(jid.user);
    } else {
      pushByte(Tags::JidPair);
      if (!jid.user.empty()) {
        writeString(jid.user);
      } else {
        pushByte(Tags::ListEmpty);
      }
      writeString(jid.server);
    }
  }

  void writeString(const std::string& str) {
    if (str.empty()) {
      writeStringRaw(str);
      return;
    }

    auto& m = tokenMap();
    auto it = m.find(str);
    // Match TS: index 0 single-byte token is falsy and skipped; but the only
    // index-0 token is "" which is already handled above.
    if (it != m.end() && !(it->second.dict < 0 && it->second.index == 0)) {
      if (it->second.dict >= 0) pushByte(Tags::Dictionary0 + it->second.dict);
      pushByte(it->second.index);
    } else if (isNibble(str)) {
      writePackedBytes(str, true);
    } else if (isHex(str)) {
      writePackedBytes(str, false);
    } else {
      // jidDecode returns empty (user+server empty) when no '@' present.
      FullJid jid = jidDecode(str);
      if (!jid.server.empty()) {
        writeJid(jid);
      } else {
        writeStringRaw(str);
      }
    }
  }
};

}  // namespace

Bytes encodeBinaryNode(const BinaryNode& node) {
  Bytes buffer{0};  // leading uncompressed flag
  Encoder enc(buffer);
  enc.encodeNode(node);
  return buffer;
}

}  // namespace wa::binary
