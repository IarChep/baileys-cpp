// Port of Baileys/src/Utils/reporting-utils.ts: the message reporting token
// WA attaches to outgoing messages (HMAC over a whitelist of proto fields).
#include <map>
#include <memory>

#include "binary/node_utils.h"
#include "crypto/cipher.h"
#include "utils/messages.h"

namespace wa::utils {

namespace {

struct Field {
  bool m = false;
  std::map<uint32_t, Field> children;
  bool hasChildren = false;
};

using Fields = std::map<uint32_t, Field>;

// {f, m, s} tree from reporting-utils.ts
Field leaf(bool m = false) { return Field{m, {}, false}; }
Field node(Fields s) { return Field{false, std::move(s), true}; }

const Fields& reportingFields() {
  static const Fields fields = [] {
    const Field ctx = node({{21, leaf()}, {22, leaf()}});
    const Field m1 = node({{1, leaf(true)}});
    const Field poll = node({{2, leaf()},
                             {3, node({{1, leaf()}, {2, leaf()}})},
                             {5, node({{21, leaf()}, {22, leaf()}})},
                             {8, node({{1, leaf()}, {2, leaf()}})}});
    Fields f;
    f[1] = leaf();
    f[3] = node({{2, leaf()}, {3, leaf()}, {8, leaf()}, {11, leaf()}, {17, ctx}, {25, leaf()}});
    f[4] = node({{1, leaf()}, {16, leaf()}, {17, ctx}});
    f[5] = node({{3, leaf()}, {4, leaf()}, {5, leaf()}, {16, leaf()}, {17, ctx}});
    f[6] = node({{1, leaf()}, {17, ctx}, {30, leaf()}});
    f[7] = node({{2, leaf()}, {7, leaf()}, {10, leaf()}, {17, ctx}, {20, leaf()}});
    f[8] = node({{2, leaf()}, {7, leaf()}, {9, leaf()}, {17, ctx}, {21, leaf()}});
    f[9] = node({{2, leaf()}, {6, leaf()}, {7, leaf()}, {13, leaf()}, {17, ctx}, {20, leaf()}});
    f[12] = node({{1, leaf()}, {2, leaf()}, {14, leaf(true)}, {15, leaf()}});
    f[18] = node({{6, leaf()}, {16, leaf()}, {17, ctx}});
    f[26] = node({{4, leaf()}, {5, leaf()}, {8, leaf()}, {13, leaf()}, {17, ctx}});
    f[28] = node({{1, leaf()}, {2, leaf()}, {4, leaf()}, {5, leaf()}, {6, leaf()}, {7, ctx}});
    f[37] = m1;
    f[49] = poll;
    f[53] = m1;
    f[55] = m1;
    f[58] = m1;
    f[59] = m1;
    f[60] = poll;
    f[64] = poll;
    f[66] = node({{2, leaf()}, {6, leaf()}, {7, leaf()}, {13, leaf()}, {17, ctx}, {20, leaf()}});
    f[74] = m1;
    f[87] = m1;
    f[88] = node({{1, leaf()}, {2, node({{1, leaf()}})}, {3, node({{21, leaf()}, {22, leaf()}})}});
    f[92] = m1;
    f[93] = m1;
    f[94] = m1;
    return f;
  }();
  return fields;
}

struct Varint {
  uint32_t value = 0;
  size_t bytes = 0;
  bool ok = false;
};

// JS numbers here are 32-bit ints (`value |= x << shift`), shift capped at 35.
Varint decodeVarint(const uint8_t* buf, size_t len, size_t offset) {
  int32_t value = 0;
  size_t bytes = 0;
  int shift = 0;
  while (offset + bytes < len) {
    const uint8_t cur = buf[offset + bytes];
    value |= static_cast<int32_t>(static_cast<uint32_t>(cur & 0x7f) << (shift & 31));
    bytes++;
    if ((cur & 0x80) == 0) return {static_cast<uint32_t>(value), bytes, true};
    shift += 7;
    if (shift > 35) return {};
  }
  return {};
}

Bytes encodeVarint(uint32_t v) {
  Bytes out;
  while (v > 0x7f) {
    out.push_back(static_cast<uint8_t>((v & 0x7f) | 0x80));
    v >>= 7;
  }
  out.push_back(static_cast<uint8_t>(v));
  return out;
}

bool extract(const uint8_t* data, size_t len, const Fields& cfg, Bytes& result) {
  std::vector<std::pair<uint32_t, Bytes>> out;
  size_t i = 0;
  static const Fields empty;
  while (i < len) {
    const Varint tag = decodeVarint(data, len, i);
    if (!tag.ok) return false;
    // JS: `tag.value >> 3` on a signed 32-bit value
    const uint32_t fieldNum = static_cast<uint32_t>(static_cast<int32_t>(tag.value) >> 3);
    const uint32_t wire = tag.value & 7;
    const size_t fieldStart = i;
    i += tag.bytes;
    auto it = cfg.find(fieldNum);
    const Field* fc = it == cfg.end() ? nullptr : &it->second;

    auto slice = [&](size_t end) -> bool {
      if (end > len) return false;
      if (fc) out.emplace_back(fieldNum, Bytes(data + fieldStart, data + end));
      i = end;
      return true;
    };
    if (wire == 0) {
      const Varint v = decodeVarint(data, len, i);
      if (!v.ok || !slice(i + v.bytes)) return false;
    } else if (wire == 1) {
      if (!slice(i + 8)) return false;
    } else if (wire == 5) {
      if (!slice(i + 4)) return false;
    } else if (wire == 2) {
      const Varint l = decodeVarint(data, len, i);
      if (!l.ok) return false;
      const size_t valStart = i + l.bytes;
      const size_t valEnd = valStart + l.value;
      if (valEnd > len) return false;
      if (!fc) {
        i = valEnd;
        continue;
      }
      if (fc->m || fc->hasChildren) {
        Bytes sub;
        if (!extract(data + valStart, valEnd - valStart, fc->hasChildren ? fc->children : empty, sub)) return false;
        if (!sub.empty()) {
          Bytes b = encodeVarint(tag.value);
          const Bytes l2 = encodeVarint(static_cast<uint32_t>(sub.size()));
          b.insert(b.end(), l2.begin(), l2.end());
          b.insert(b.end(), sub.begin(), sub.end());
          out.emplace_back(fieldNum, std::move(b));
        }
        i = valEnd;
        continue;
      }
      out.emplace_back(fieldNum, Bytes(data + fieldStart, data + valEnd));
      i = valEnd;
    } else {
      return false;
    }
  }
  std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
  result.clear();
  for (auto& [n, b] : out) result.insert(result.end(), b.begin(), b.end());
  return true;
}

}  // namespace

bool shouldIncludeReportingToken(const proto::Message& m) {
  return !m.has_reactionmessage() && !m.has_encreactionmessage() && !m.has_enceventresponsemessage() &&
         !m.has_pollupdatemessage();
}

std::optional<binary::BinaryNode> getMessageReportingToken(const Bytes& msgProtobuf, const proto::Message& message,
                                                           const WAMessageKey& key) {
  const std::string& secret = message.messagecontextinfo().messagesecret();
  if (secret.empty() || key.id.empty()) return std::nullopt;
  const std::string& from = key.fromMe ? key.remoteJid : (!key.participant.empty() ? key.participant : key.remoteJid);
  const std::string& to = key.fromMe ? (!key.participant.empty() ? key.participant : key.remoteJid) : key.remoteJid;

  // generateMsgSecretKey('Report Token', id, from, to, secret): HKDF info is
  // the concatenation, as a latin1 string (bytes unchanged for ASCII JIDs).
  const std::string useCase = key.id + from + to + "Report Token";
  const Bytes reportingSecret =
      crypto::hkdf(Bytes(secret.begin(), secret.end()), 32, {}, Bytes(useCase.begin(), useCase.end()));

  Bytes content;
  if (!extract(msgProtobuf.data(), msgProtobuf.size(), reportingFields(), content) || content.empty())
    return std::nullopt;
  Bytes token = crypto::hmacSha256(reportingSecret, content);
  token.resize(16);
  return binary::node("reporting", {},
                      std::vector<binary::BinaryNode>{binary::node("reporting_token", {{"v", "2"}}, token)});
}

}  // namespace wa::utils
