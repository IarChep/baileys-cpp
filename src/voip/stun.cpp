#include "voip/stun.h"

#include <zlib.h>

#include <algorithm>

#include "crypto/cipher.h"

namespace wa::voip {
namespace {

constexpr uint32_t kMagic = 0x2112a442;
constexpr uint32_t kFingerprintXor = 0x5354554e;

void put16(Bytes& b, uint16_t v) {
  b.push_back(static_cast<uint8_t>(v >> 8));
  b.push_back(static_cast<uint8_t>(v));
}
void put32(Bytes& b, uint32_t v) {
  for (int s = 24; s >= 0; s -= 8) b.push_back(static_cast<uint8_t>(v >> s));
}
uint16_t get16(std::span<const uint8_t> b, size_t at) noexcept {
  return static_cast<uint16_t>(static_cast<unsigned>(b[at]) << 8 | b[at + 1]);
}

Bytes header(uint16_t type, size_t bodyLen, const StunTransactionId& tx) {
  Bytes h;
  h.reserve(20 + bodyLen);
  put16(h, type);
  put16(h, static_cast<uint16_t>(bodyLen));
  put32(h, kMagic);
  h.insert(h.end(), tx.begin(), tx.end());
  return h;
}

void putVarint(Bytes& b, uint64_t v) {
  while (v >= 0x80) {
    b.push_back(static_cast<uint8_t>(v | 0x80));
    v >>= 7;
  }
  b.push_back(static_cast<uint8_t>(v));
}

// (participant, layer) of each of the nine relay streams.
constexpr std::array<std::pair<uint32_t, uint32_t>, 9> kDescriptorPlan{
    {{0, 0}, {0, 1}, {0, 2}, {1, 0}, {1, 1}, {1, 2}, {2, 0}, {2, 1}, {2, 2}}};

}  // namespace

Bytes stunAttribute(uint16_t type, std::span<const uint8_t> value) {
  Bytes out;
  put16(out, type);
  put16(out, static_cast<uint16_t>(value.size()));
  out.insert(out.end(), value.begin(), value.end());
  out.resize(out.size() + (4 - value.size() % 4) % 4, 0);
  return out;
}

uint32_t stunCrc32(std::span<const uint8_t> data) noexcept {
  return static_cast<uint32_t>(::crc32(::crc32(0L, nullptr, 0), data.data(), static_cast<uInt>(data.size())));
}

Bytes encodeStun(uint16_t type, const StunTransactionId& tx, std::span<const uint8_t> attrs,
                 std::span<const uint8_t> integrityKey, bool fingerprint) {
  Bytes body(attrs.begin(), attrs.end());
  if (!integrityKey.empty()) {
    // The length in the MAC'd header already counts the MI attribute (RFC 8489 §14.5).
    const Bytes h = header(type, body.size() + 24, tx);
    const Bytes mac = crypto::hmacSha1(integrityKey, {h, body});
    const Bytes attr = stunAttribute(kStunAttrMessageIntegrity, mac);
    body.insert(body.end(), attr.begin(), attr.end());
  }
  if (fingerprint) {
    Bytes crcInput = header(type, body.size() + 8, tx);
    crcInput.insert(crcInput.end(), body.begin(), body.end());
    Bytes fp;
    put32(fp, stunCrc32(crcInput) ^ kFingerprintXor);
    const Bytes attr = stunAttribute(kStunAttrFingerprint, fp);
    body.insert(body.end(), attr.begin(), attr.end());
  }
  Bytes out = header(type, body.size(), tx);
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

std::array<uint8_t, 6> xorRelayEndpoint(uint32_t ipv4, uint16_t port) noexcept {
  const auto xport = static_cast<uint16_t>(port ^ (kMagic >> 16));
  const uint32_t xip = ipv4 ^ kMagic;
  return {static_cast<uint8_t>(xport >> 8), static_cast<uint8_t>(xport),    static_cast<uint8_t>(xip >> 24),
          static_cast<uint8_t>(xip >> 16),  static_cast<uint8_t>(xip >> 8), static_cast<uint8_t>(xip)};
}

Bytes wasmStreamDescriptors(const std::array<uint32_t, 9>& ssrcs) {
  Bytes out;
  for (size_t i = 0; i < ssrcs.size(); ++i) {
    if (ssrcs[i] == 0) continue;
    const auto [participant, layer] = kDescriptorPlan[i];
    Bytes inner;
    if (participant != 0) {
      inner.push_back(0x08);  // field 1, varint
      putVarint(inner, participant);
    }
    if (layer != 0) {
      inner.push_back(0x10);  // field 2, varint
      putVarint(inner, layer);
    }
    inner.push_back(0x18);  // field 3, varint
    putVarint(inner, ssrcs[i]);
    out.push_back(0x0a);  // field 1, length-delimited
    putVarint(out, inner.size());
    out.insert(out.end(), inner.begin(), inner.end());
  }
  return out;
}

Bytes buildWasmAllocate(const StunTransactionId& tx, std::span<const uint8_t> relayToken,
                        const std::array<uint8_t, 6>& xorEndpoint, const std::array<uint32_t, 9>& ssrcs,
                        std::span<const uint8_t> integrityKey) {
  Bytes attrs = stunAttribute(kStunAttrRelayToken, relayToken);
  const Bytes descriptors = stunAttribute(kStunAttrStreamDescriptors, wasmStreamDescriptors(ssrcs));
  attrs.insert(attrs.end(), descriptors.begin(), descriptors.end());
  std::array<uint8_t, 8> endpoint{0x00, 0x01};
  std::copy(xorEndpoint.begin(), xorEndpoint.end(), endpoint.begin() + 2);
  const Bytes ep = stunAttribute(kStunAttrWasmRelayEndpoint, endpoint);
  attrs.insert(attrs.end(), ep.begin(), ep.end());
  return encodeStun(kStunAllocateRequest, tx, attrs, integrityKey, false);
}

std::array<uint8_t, 20> buildPing(const StunTransactionId& tx) noexcept {
  std::array<uint8_t, 20> out{0x08, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42};
  std::copy(tx.begin(), tx.end(), out.begin() + 8);
  return out;
}

std::optional<uint16_t> stunType(std::span<const uint8_t> p) noexcept {
  if (p.size() < 2 || (p[0] & 0xc0) != 0) return std::nullopt;
  return static_cast<uint16_t>((p[0] & 0x3fu) << 8 | p[1]);
}

std::optional<Bytes> bindingSuccessFor(std::span<const uint8_t> request, std::span<const uint8_t> integrityKey) {
  if (integrityKey.empty() || request.size() < 20 || stunType(request) != kStunBindingRequest) return std::nullopt;
  StunTransactionId tx{};
  std::copy_n(request.begin() + 8, 12, tx.begin());
  return encodeStun(kStunBindingSuccess, tx, {}, integrityKey, true);
}

bool isAllocateOrBindingSuccess(std::span<const uint8_t> p) noexcept {
  const auto t = p.size() >= 20 ? stunType(p) : std::nullopt;
  return t == kStunAllocateSuccess || t == kStunBindingSuccess;
}

bool isAllocateError(std::span<const uint8_t> p) noexcept { return stunType(p) == kStunAllocateError; }

bool isPong(std::span<const uint8_t> p, const StunTransactionId& tx) noexcept {
  return p.size() >= 20 && stunType(p) == kStunWhatsappPong && std::equal(tx.begin(), tx.end(), p.begin() + 8);
}

std::optional<uint16_t> stunErrorCode(std::span<const uint8_t> p) noexcept {
  const auto t = p.size() >= 20 ? stunType(p) : std::nullopt;
  if (t != kStunAllocateError && t != 0x0111) return std::nullopt;  // allocate / binding error
  const size_t end = std::min<size_t>(20 + get16(p, 2), p.size());
  for (size_t at = 20; at + 4 <= end;) {
    const uint16_t type = get16(p, at), len = get16(p, at + 2);
    if (type == kStunAttrErrorCode && len >= 4 && at + 8 <= p.size())
      return static_cast<uint16_t>(p[at + 6] * 100 + p[at + 7]);
    at += 4 + len + (4 - len % 4) % 4;
  }
  return std::nullopt;
}

std::vector<StunAttribute> stunAttributes(std::span<const uint8_t> p) {
  std::vector<StunAttribute> out;
  if (p.size() < 20 || !stunType(p)) return out;
  for (size_t at = 20; at + 4 <= p.size();) {
    const uint16_t type = get16(p, at), len = get16(p, at + 2);
    if (at + 4 + len > p.size()) return {};
    out.push_back({type, p.subspan(at + 4, len)});
    at += 4 + len + (4 - len % 4) % 4;
  }
  return out;
}

PacketKind classify(std::span<const uint8_t> p) noexcept {
  if (p.size() < 2) return PacketKind::Other;
  if ((p[0] & 0xc0) == 0) return PacketKind::Stun;
  if (p[1] >= 192 && p[1] <= 223) return PacketKind::Rtcp;
  return (p[0] >> 6) == 2 ? PacketKind::Rtp : PacketKind::Other;
}

}  // namespace wa::voip
