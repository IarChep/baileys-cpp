// ETSI TS 102 369 Bundling of Data Chunks (BDC), Data (D), Acknowledgement
// (A) and Miscellaneous (M) test purposes: nplab's sctp-{bdc,d,a,m}-tests/*.pkt
// (BSD-2-Clause) on PacketScript. Map: README.md.
#include <gtest/gtest.h>

#include "etsi.h"

using namespace wa::sctp::test::etsi;

namespace {

Chunk data100(uint32_t tsn, uint16_t ssn, uint8_t flags = kFlagBeginning | kFlagEnding) {
  return data(tsn, 0, ssn, 0, Bytes(100, 'd'), flags);
}
// The scripts' 1500-byte IPv4 MTU: 1480 bytes of SCTP, so 1452 bytes of payload per DATA chunk.
Options mtu1500(Options o = {}) {
  o.mtu = 1480;
  return o;
}
uint32_t cumOf(const Sent& s) { return be32(s.chunk().value); }

}  // namespace

// ---------------------------------------------------------------- BDC

// INIT bundled with DATA: the packet is discarded (§6.10).
TEST(Etsi, SCTP_BDC_I_7_1) {
  PacketScript s;
  s.inject({init(1, 1, 1, 1), data100(1, 0)});
  s.expectNothingFor(1s);
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
}

// INIT ACK bundled with DATA: discarded, INIT retransmitted. (The script's
// ABORT after it is FreeBSD's; the TP is the discard.)
TEST(Etsi, SCTP_BDC_I_7_2) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject({initAck(2, 1, 1, 1, {stateCookie4()}), data100(1, 0)});
  s.expect(ChunkType::Init, 1s);
  EXPECT_EQ(s.assoc().state(), State::CookieWait);
}

// SHUTDOWN COMPLETE bundled with DATA: discarded, SHUTDOWN ACK retransmitted.
TEST(Etsi, SCTP_BDC_I_7_3) {
  PacketScript s;
  s.establishPassive(1);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::ShutdownAck);
  s.inject({shutdownComplete(), data100(1, 0)});
  s.expect(ChunkType::ShutdownAck, 1s);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
  EXPECT_TRUE(s.messages.empty());
}

// COOKIE ECHO + DATA: COOKIE ACK + SACK.
TEST(Etsi, SCTP_BDC_V_7_4) {
  PacketScript s;
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
  s.echoCookie({data100(1, 0)});
  const Sent p = s.expect(ChunkType::CookieAck);
  ASSERT_EQ(p.chunks.size(), 2u);
  EXPECT_EQ(p.chunk(1).type, ChunkType::Sack);
  EXPECT_EQ(be32(p.chunk(1).value), 1u);
  ASSERT_EQ(s.messages.size(), 1u);
  EXPECT_EQ(s.messages[0].data.size(), 100u);
  peerCloses(s);
}

// COOKIE ACK + DATA: SACK.
TEST(Etsi, SCTP_BDC_V_7_5) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 1, {stateCookie4()}));
  s.expect(ChunkType::CookieEcho);
  s.inject({cookieAck(), data100(1, 0)});
  EXPECT_EQ(s.messages.size(), 1u);
  EXPECT_EQ(cumOf(s.expect(ChunkType::Sack)), 1u);
  peerCloses(s);
}

// SHUTDOWN + SACK: SHUTDOWN ACK.
TEST(Etsi, SCTP_BDC_V_7_6) {
  PacketScript s;
  s.establishPassive(1);
  s.inject({shutdown(s.cumAck()), sack(s.cumAck(), 1500)});
  s.expect(ChunkType::ShutdownAck);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
}

// SACK + DATA: SACK.
TEST(Etsi, SCTP_BDC_V_7_7) {
  PacketScript s;
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
  s.advance(100ms);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  s.inject({sack(s.cumAck(), 1500), data100(1, 0)});
  EXPECT_EQ(s.messages.size(), 1u);
  EXPECT_EQ(cumOf(s.expect(ChunkType::Sack)), 1u);
  peerCloses(s);
}

// SHUTDOWN ACK + DATA in SHUTDOWN-SENT: SHUTDOWN COMPLETE, the DATA is not delivered.
TEST(Etsi, SCTP_BDC_V_7_8) {
  PacketScript s;
  s.establishActive(1);
  s.shutdown();
  s.expect(ChunkType::Shutdown);
  s.inject({shutdownAck(), data100(1, 0)});
  s.expect(ChunkType::ShutdownComplete);
  EXPECT_TRUE(s.closed);
  EXPECT_TRUE(s.messages.empty());
}

// ---------------------------------------------------------------- D

// DATA without user data: ABORT No User Data with its TSN.
TEST(Etsi, SCTP_D_I_8_11) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  s.inject(data(1, 0, 0, 0, {}));
  const Sent a = s.expect(ChunkType::Abort);
  EXPECT_EQ(a.chunk().flags, 0);
  const auto causes = tlvsOf(a.chunk().value);
  ASSERT_EQ(causes.size(), 1u);
  EXPECT_EQ(causes[0].first, static_cast<uint16_t>(Cause::NoUserData));
  EXPECT_EQ(be32(causes[0].second), 1u);
  EXPECT_TRUE(s.aborted);
}

// DATA retransmitted on T3-rtx expiry.
TEST(Etsi, SCTP_D_I_8_5) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  const Sent d = s.expect(ChunkType::Data);
  EXPECT_EQ(d.chunk().value.size(), 1012u);
  const Sent r = s.expect(ChunkType::Data, 100ms);
  EXPECT_EQ(be32(r.chunk().value), be32(d.chunk().value));
}

// A SACK older than the last one is ignored; T3 retransmits.
TEST(Etsi, SCTP_D_O_8_12) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  s.inject(sack(s.cumAck(1), 1500));
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  s.inject(sack(s.cumAck(0), 1500, {{2, 2}}));
  const Sent r = s.expect(ChunkType::Data, 100ms);
  EXPECT_EQ(be32(r.chunk().value), s.cumAck(2));
  s.inject(sack(s.cumAck(2), 1500));
  s.expectNothingFor(1s);
}

// Receiving: delayed SACK, duplicates reported at once.
TEST(Etsi, SCTP_D_O_8_6) {
  PacketScript s;
  s.establishActive(1);
  s.inject(data100(1, 0));
  EXPECT_EQ(cumOf(s.expect(ChunkType::Sack)), 1u);
  s.advance(100ms);
  s.inject(data100(2, 1));
  s.advance(100ms);
  s.inject(data100(2, 1));
  const Sent dupPacket = s.expect(ChunkType::Sack);
  const auto dup = SackChunkView::parse(dupPacket.chunk().view());
  EXPECT_EQ(dup->cumTsnAck, 2u);
  ASSERT_EQ(dup->duplicates.size(), 1u);
  EXPECT_EQ(dup->duplicates[0], 2u);
  s.advance(100ms);
  s.inject(data100(3, 2));
  EXPECT_EQ(cumOf(s.expect(ChunkType::Sack, 200ms)), 3u);
  EXPECT_EQ(s.messages.size(), 3u);
}

// Zero window: one chunk may still be in flight, probed on T3 until the window opens.
TEST(Etsi, SCTP_D_O_8_7) {
  PacketScript s(mtu1500(rtoInfo(100, 800, 100)));
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1452, 'w')), Error::None);
  EXPECT_EQ(s.expect(ChunkType::Data).chunk().value.size(), 1464u);
  s.inject(sack(s.cumAck(1), 0));
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1452, 'w')), Error::None);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1452, 'w')), Error::None);
  EXPECT_EQ(be32(s.expect(ChunkType::Data).chunk().value), s.cumAck(2));
  s.expect(ChunkType::Data, 100ms);
  s.expect(ChunkType::Data, 200ms);
  s.inject(sack(s.cumAck(2), 1500));
  EXPECT_EQ(be32(s.expect(ChunkType::Data).chunk().value), s.cumAck(3));
  s.inject(sack(s.cumAck(3), 1500));
  s.expectNothingFor(1s);
}

// Zero window with a fragmented message.
TEST(Etsi, SCTP_D_O_8_8) {
  PacketScript s(mtu1500(rtoInfo(100, 800, 100)));
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(3000, 'w')), Error::None);
  EXPECT_EQ(s.expect(ChunkType::Data).chunk().flags, kFlagBeginning);
  s.inject(sack(s.cumAck(1), 0));
  EXPECT_EQ(s.expect(ChunkType::Data).chunk().flags, 0);
  s.inject(sack(s.cumAck(1), 0));
  s.expect(ChunkType::Data, 100ms);
  s.inject(sack(s.cumAck(1), 0));
  s.expect(ChunkType::Data, 200ms);
  s.inject(sack(s.cumAck(1), 0));
  s.advance(200ms);
  s.inject(sack(s.cumAck(1), 1500));
  s.expect(ChunkType::Data, 200ms);
  s.inject(sack(s.cumAck(2), 1500));
  const Sent last = s.expect(ChunkType::Data);
  EXPECT_EQ(last.chunk().flags, kFlagEnding);
  EXPECT_EQ(last.chunk().value.size(), 12u + 3000 - 2 * 1452);
  s.inject(sack(s.cumAck(3), 1500));
}

// Idle, then more data.
TEST(Etsi, SCTP_D_V_8_10) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(100, 'w')), Error::None);
  s.expect(ChunkType::Data);
  s.inject(sack(s.cumAck(1), 1500));
  s.expectNothingFor(1s);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(100, 'w')), Error::None);
  EXPECT_EQ(be32(s.expect(ChunkType::Data).chunk().value), s.cumAck(2));
  s.inject(sack(s.cumAck(2), 1500));
}

// A message that fills the MTU goes as one DATA chunk.
TEST(Etsi, SCTP_D_V_8_1) {
  PacketScript s(mtu1500());
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1452, 'w')), Error::None);
  const Sent d = s.expect(ChunkType::Data);
  EXPECT_EQ(d.chunk().flags, kFlagBeginning | kFlagEnding);
  EXPECT_EQ(d.chunk().value.size(), 1464u);
  s.inject(sack(s.cumAck(1), 1500));
}

// One larger: fragmented; the second fragment waits for the peer's 1500-byte window.
TEST(Etsi, SCTP_D_V_8_2) {
  PacketScript s(mtu1500());
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(2000, 'w')), Error::None);
  EXPECT_EQ(s.expect(ChunkType::Data).chunk().flags, kFlagBeginning);
  s.expectNothingFor(10ms);
  s.inject(sack(s.cumAck(1), 1500));
  const Sent e = s.expect(ChunkType::Data);
  EXPECT_EQ(e.chunk().flags, kFlagEnding);
  EXPECT_EQ(e.chunk().value.size(), 12u + 548);
  s.inject(sack(s.cumAck(2), 1500));
}

// Receiving a fragmented message.
TEST(Etsi, SCTP_D_V_8_3) {
  PacketScript s;
  s.establishActive(1);
  s.inject(data100(1, 0, kFlagBeginning));
  EXPECT_EQ(cumOf(s.expect(ChunkType::Sack)), 1u);
  s.inject(data100(2, 0, 0));
  s.inject(data100(3, 0, kFlagEnding));
  EXPECT_EQ(cumOf(s.expect(ChunkType::Sack)), 3u);
  ASSERT_EQ(s.messages.size(), 1u);
  EXPECT_EQ(s.messages[0].data.size(), 300u);
}

TEST(Etsi, SCTP_D_V_8_4) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  s.inject(sack(s.cumAck(1), 1500));
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  s.expect(ChunkType::Data, 100ms);
}

// Retransmission after a T3 back-off with a small cwnd (the script allows 750 ms of slack).
TEST(Etsi, SCTP_D_V_8_9) {
  PacketScript s(mtu1500(rtoInfo(100, 800, 100)));
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 1, {stateCookie4()}, 5000));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  const auto write = [&] { ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1452, 'w')), Error::None); };
  write();
  s.expect(ChunkType::Data);
  s.expect(ChunkType::Data, 100ms);
  s.inject(sack(s.cumAck(1), 5000));
  write();
  EXPECT_EQ(be32(s.expect(ChunkType::Data).chunk().value), s.cumAck(2));
  write();
  EXPECT_EQ(be32(s.expect(ChunkType::Data).chunk().value), s.cumAck(3));
  s.inject(sack(s.cumAck(1), 5000, {{2, 2}}));
  write();
  EXPECT_EQ(be32(s.expect(ChunkType::Data).chunk().value), s.cumAck(4));
  write();
  const Sent r = s.expect(ChunkType::Data, 200ms, 750ms);
  EXPECT_EQ(be32(r.chunk().value), s.cumAck(2));
}

// ---------------------------------------------------------------- A

// Out of order: immediate SACK with a gap; the filling DATA is acknowledged within 200 ms.
// (The script's second, identical SACK is FreeBSD's.)
TEST(Etsi, SCTP_A_O_9_3) {
  PacketScript s;
  s.establishPassive(1);
  s.inject(data100(1, 0));
  EXPECT_EQ(cumOf(s.expect(ChunkType::Sack)), 1u);
  s.inject(data100(3, 2));
  const Sent gapPacket = s.expect(ChunkType::Sack);
  const auto gap = SackChunkView::parse(gapPacket.chunk().view());
  EXPECT_EQ(gap->cumTsnAck, 1u);
  ASSERT_EQ(gap->gaps.size(), 1u);
  EXPECT_EQ(gap->gaps[0].start, 2);
  EXPECT_EQ(gap->gaps[0].end, 2);
  s.inject(data100(2, 1));
  EXPECT_EQ(s.messages.size(), 3u);
  EXPECT_EQ(cumOf(s.expect(ChunkType::Sack, 200ms)), 3u);
  peerCloses(s);
}

TEST(Etsi, SCTP_A_V_9_1) {
  PacketScript s;
  s.establishPassive(1);
  s.inject(data100(1, 0));
  EXPECT_EQ(cumOf(s.expect(ChunkType::Sack)), 1u);
  peerCloses(s);
}

TEST(Etsi, SCTP_A_V_9_2) {
  PacketScript s;
  s.establishPassive(1);
  s.inject({data100(1, 0), data100(2, 1), data100(3, 2)});
  EXPECT_EQ(s.messages.size(), 3u);
  EXPECT_EQ(cumOf(s.expect(ChunkType::Sack)), 3u);
  peerCloses(s);
}

// ---------------------------------------------------------------- M

// Unknown chunk types before DATA (§3.2), the four actions.
TEST(Etsi, SCTP_M_I_10_1) {  // 11: skip, report
  PacketScript s;
  s.establishActive(1);
  s.inject({{static_cast<ChunkType>(0xef), 0, {1}}, data(1, 0, 0, 0, Bytes(1000, 'd'))});
  const Sent p = s.expect(ChunkType::Error);
  ASSERT_EQ(p.chunks.size(), 2u);
  const auto causes = tlvsOf(p.chunk().value);
  ASSERT_EQ(causes.size(), 1u);
  EXPECT_EQ(causes[0].first, static_cast<uint16_t>(Cause::UnrecognizedChunk));
  EXPECT_EQ(causes[0].second, (Bytes{0xef, 0, 0, 5, 1}));
  EXPECT_EQ(p.chunk(1).type, ChunkType::Sack);
  EXPECT_EQ(s.messages.size(), 1u);
}

TEST(Etsi, SCTP_M_I_10_2) {  // 00: stop, discard the packet
  PacketScript s;
  s.establishActive(1);
  s.inject({{static_cast<ChunkType>(0x2f), 0, {1}}, data(1, 0, 0, 0, Bytes(1000, 'd'))});
  s.expectNothingFor(10ms);
  EXPECT_TRUE(s.messages.empty());
  weClose(s, 0);
}

TEST(Etsi, SCTP_M_I_10_3) {  // 01: stop, discard, report
  PacketScript s;
  s.establishActive(1);
  s.inject({{static_cast<ChunkType>(0x6f), 0, {1}}, data(1, 0, 0, 0, Bytes(1000, 'd'))});
  EXPECT_EQ(s.expect(ChunkType::Error).chunks.size(), 1u);
  EXPECT_TRUE(s.messages.empty());
  weClose(s, 0);
}

TEST(Etsi, SCTP_M_I_10_4) {  // 10: skip
  PacketScript s;
  s.establishActive(1);
  s.inject({{static_cast<ChunkType>(0xaf), 0, {1}}, data(1, 0, 0, 0, Bytes(1000, 'd'))});
  EXPECT_EQ(cumOf(s.expect(ChunkType::Sack)), 1u);
  EXPECT_EQ(s.messages.size(), 1u);
  weClose(s, 1);
}
