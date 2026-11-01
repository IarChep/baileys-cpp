#pragma once
// Shared steps of the ETSI TS 102 369 scripts (nplab packetdrill translations).
#include <gtest/gtest.h>

#include <initializer_list>
#include <string_view>

#include "packet_script.h"

namespace wa::sctp::test::etsi {

using namespace wa::sctp;
using namespace wa::sctp::test;
using wa::Bytes;

// setsockopt(SCTP_RTOINFO, {srto_initial, srto_max, srto_min}).
inline Options rtoInfo(int initialMs, int maxMs, int minMs) {
  Options o;
  o.rtoInitial = std::chrono::milliseconds(initialMs);
  o.rtoMax = std::chrono::milliseconds(maxMs);
  o.rtoMin = std::chrono::milliseconds(minMs);
  return o;
}

inline Bytes ipv4Param(uint8_t a, uint8_t b, uint8_t c, uint8_t d) { return tlv(kParamIpv4, {a, b, c, d}); }
inline Bytes ipv6Param() {  // fe80::250:56ff:fe24:9e6
  return tlv(kParamIpv6, {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x50, 0x56, 0xff, 0xfe, 0x24, 0x09, 0xe6});
}
inline Bytes hostNameParam() { return tlv(kParamHostName, {'a', '.', 'b', 0}); }
inline Bytes cookiePreservative(uint32_t ms) {
  return tlv(kParamCookiePreservative, {static_cast<uint8_t>(ms >> 24), static_cast<uint8_t>(ms >> 16),
                                        static_cast<uint8_t>(ms >> 8), static_cast<uint8_t>(ms)});
}
inline Bytes supportedAddressTypes(std::initializer_list<uint16_t> types) {
  Bytes v;
  for (uint16_t t : types) v.insert(v.end(), {static_cast<uint8_t>(t >> 8), static_cast<uint8_t>(t)});
  return tlv(kParamSupportedAddressTypes, v);
}

inline std::optional<Cause> firstCause(const Sent& s) {
  const auto causes = tlvsOf(s.chunk().value);
  if (causes.empty()) return std::nullopt;
  return static_cast<Cause>(causes[0].first);
}

// close() on our side: SHUTDOWN carrying the peer's last TSN, SHUTDOWN ACK, SHUTDOWN COMPLETE.
inline void weClose(PacketScript& s, uint32_t cumTsn) {
  s.shutdown();
  EXPECT_EQ(be32(s.expect(ChunkType::Shutdown).chunk().value), cumTsn);
  s.inject(shutdownAck());
  s.expect(ChunkType::ShutdownComplete);
  EXPECT_TRUE(s.closed);
}

// The peer closes: SHUTDOWN, our SHUTDOWN ACK, its SHUTDOWN COMPLETE (with the T bit if asked).
inline void peerCloses(PacketScript& s, bool tBit = false) {
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::ShutdownAck);
  s.inject(shutdownComplete(tBit));
  EXPECT_TRUE(s.closed);
  EXPECT_EQ(s.assoc().state(), State::Closed);
}
inline void peerClosesWithTBit(PacketScript& s) { peerCloses(s, true); }

// After the association is gone, a HEARTBEAT is out of the blue: ABORT with T (§8.4 rule 8).
inline void heartbeatGetsAbortT(PacketScript& s) {
  s.inject(heartbeat({1, 2, 3, 4, 5}));
  const Sent a = s.expect(ChunkType::Abort);
  EXPECT_EQ(a.chunk().flags, kFlagT);
  EXPECT_EQ(a.header.vtag, s.localTag);
}

// INIT with the given parameters (8 bytes each); the INIT ACK reports exactly
// those at `reported` indexes, each in its own Unrecognized Parameter, and the
// association still comes up and closes.
inline void expectUnrecognizedReported(std::initializer_list<uint16_t> types, std::initializer_list<size_t> reported) {
  PacketScript s;
  std::vector<Bytes> params;
  uint8_t fill = 1;
  for (uint16_t t : types) {
    params.push_back(tlv(t, Bytes(4, fill)));
    ++fill;
  }
  s.inject(init(1, 1, 1, 1, params));
  const Sent ack = s.expect(ChunkType::InitAck);
  const std::span<const uint8_t> value = ack.chunk().value;
  std::vector<Bytes> got;
  for (const auto& [type, v] : tlvsOf(value.subspan(std::min<size_t>(16, value.size()))))
    if (type == kParamUnrecognized) got.push_back(v);
  std::vector<Bytes> want;
  for (size_t i : reported) want.push_back(params[i]);
  EXPECT_EQ(got, want);
  EXPECT_TRUE(initParam(ack.chunk(), kParamStateCookie));
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  peerCloses(s, 0);
}

}  // namespace wa::sctp::test::etsi
