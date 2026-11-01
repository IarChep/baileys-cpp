// ETSI TS 102 369 Association Termination (AT) test purposes: nplab's
// sctp-at-tests/*.pkt (BSD-2-Clause) on PacketScript. Map: README.md.
#include <gtest/gtest.h>

#include "etsi.h"

using namespace wa::sctp::test::etsi;

// shutdown() with data outstanding: SHUTDOWN after its SACK.
TEST(Etsi, SCTP_AT_I_2_3) {
  PacketScript s;
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  s.shutdown();
  EXPECT_EQ(s.assoc().state(), State::ShutdownPending);
  s.advance(100ms);
  s.inject(sack(s.cumAck(1), 1500));
  weClose(s, 0);
}

// SHUTDOWN retransmitted on T2-shutdown expiry.
TEST(Etsi, SCTP_AT_I_2_4) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  s.shutdown();
  s.expect(ChunkType::Shutdown);
  s.expect(ChunkType::Shutdown, 100ms);
}

// SHUTDOWN never acknowledged: T5-shutdown-guard (5 × RTO.Max) aborts.
TEST(Etsi, SCTP_AT_I_2_5) {
  PacketScript s(rtoInfo(500, 1000, 500));
  s.establishActive(1);
  s.shutdown();
  s.expect(ChunkType::Shutdown);
  for (int ms : {500, 1000, 1000, 1000, 1000}) s.expect(ChunkType::Shutdown, std::chrono::milliseconds(ms));
  const Sent a = s.expect(ChunkType::Abort, 500ms);
  EXPECT_EQ(a.chunk().flags, 0);
  EXPECT_TRUE(s.aborted);
  s.advance(100ms);
  heartbeatGetsAbortT(s);
}

// No new data accepted after shutdown().
TEST(Etsi, SCTP_AT_I_2_7_1) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  s.shutdown();
  s.expect(ChunkType::Shutdown);
  EXPECT_NE(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'x')), Error::None);
  s.expect(ChunkType::Shutdown, 100ms);
  s.inject(shutdownAck());
  s.expect(ChunkType::ShutdownComplete);
  EXPECT_TRUE(s.closed);
}

// The peer's SHUTDOWN with our DATA outstanding: no new data; SHUTDOWN ACK once it is acknowledged.
TEST(Etsi, SCTP_AT_I_2_7_2) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  s.inject(shutdown(s.cumAck()));
  EXPECT_NE(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'x')), Error::None);
  s.inject(shutdown(s.cumAck(1)));
  s.expect(ChunkType::ShutdownAck);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
}

TEST(Etsi, SCTP_AT_I_2_7_3) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  s.shutdown();
  EXPECT_NE(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'x')), Error::None);
  s.inject(sack(s.cumAck(1), 1500));
  weClose(s, 0);
}

// ... nor after the peer's SHUTDOWN.
TEST(Etsi, SCTP_AT_I_2_7_4) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::ShutdownAck);
  EXPECT_NE(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'x')), Error::None);
  s.expect(ChunkType::ShutdownAck, 100ms);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
}

// DATA arriving in SHUTDOWN-SENT: delivered, answered with SHUTDOWN + SACK.
// (FreeBSD's extra lone SHUTDOWNs in the script are not part of the TP.)
TEST(Etsi, SCTP_AT_I_2_8) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 1, {stateCookie4()}, 4500));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  s.shutdown();
  EXPECT_EQ(be32(s.expect(ChunkType::Shutdown).chunk().value), 0u);
  for (uint32_t tsn = 1; tsn <= 2; ++tsn) {
    s.inject(data(tsn, 0, static_cast<uint16_t>(tsn - 1), 0, Bytes(1000, 'd')));
    const Sent p = s.expect(ChunkType::Shutdown);
    EXPECT_EQ(be32(p.chunk().value), tsn);
    ASSERT_EQ(p.chunks.size(), 2u);
    EXPECT_EQ(p.chunk(1).type, ChunkType::Sack);
    EXPECT_EQ(be32(p.chunk(1).value), tsn);
  }
  EXPECT_EQ(s.messages.size(), 2u);
  s.expect(ChunkType::Shutdown, 100ms);
  s.inject(shutdownAck());
  s.expect(ChunkType::ShutdownComplete);
  EXPECT_TRUE(s.closed);
}

// DATA after the peer's own SHUTDOWN is not taken.
TEST(Etsi, SCTP_AT_I_2_9) {
  PacketScript s(rtoInfo(500, 800, 500));
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  s.inject(shutdown(s.cumAck()));
  s.advance(100ms);
  s.inject(data(1, 0, 1, 0, Bytes(1000, 'd')));
  s.advance(100ms);
  s.inject(sack(s.cumAck(1), 1500));
  s.expect(ChunkType::ShutdownAck);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
  EXPECT_TRUE(s.messages.empty());
}

// Our DATA keeps being retransmitted after the peer's SHUTDOWN until acknowledged.
TEST(Etsi, SCTP_AT_I_2_10) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::Data, 100ms);
  s.inject(shutdown(s.cumAck()));
  s.advance(100ms);
  s.inject(sack(s.cumAck(1), 1500));
  s.expect(ChunkType::ShutdownAck);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
}

// SHUTDOWN ACK retransmitted on T2-shutdown expiry.
TEST(Etsi, SCTP_AT_I_2_11) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::ShutdownAck);
  s.expect(ChunkType::ShutdownAck, 100ms);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
}

// SHUTDOWN ACK never completed: ABORT after Association.Max.Retrans (10).
TEST(Etsi, SCTP_AT_I_2_12) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::ShutdownAck);
  for (int ms : {100, 200, 400, 800, 800, 800, 800, 800, 800, 800})
    s.expect(ChunkType::ShutdownAck, std::chrono::milliseconds(ms));
  const Sent a = s.expect(ChunkType::Abort, 800ms);
  EXPECT_EQ(a.chunk().flags, 0);
  EXPECT_TRUE(s.aborted);
  s.advance(200ms);
  heartbeatGetsAbortT(s);
}

// Completed shutdown leaves no association: HEARTBEAT is out of the blue.
TEST(Etsi, SCTP_AT_I_2_13) {
  PacketScript s(rtoInfo(500, 800, 500));
  s.establishActive(1);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::ShutdownAck);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
  s.advance(200ms);
  heartbeatGetsAbortT(s);
}

// A SHUTDOWN that acknowledges our DATA: SHUTDOWN ACK at once.
TEST(Etsi, SCTP_AT_V_2_14) {
  PacketScript s;
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  s.inject(shutdown(s.cumAck(1)));
  s.expect(ChunkType::ShutdownAck);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
}

// The peer's ABORT ends the association.
TEST(Etsi, SCTP_AT_V_2_2) {
  PacketScript s;
  s.establishActive(1);
  s.inject(abortChunk());
  EXPECT_TRUE(s.aborted);
  EXPECT_EQ(s.assoc().state(), State::Closed);
  s.advance(100ms);
  heartbeatGetsAbortT(s);
}

TEST(Etsi, SCTP_AT_V_2_6) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  s.shutdown();
  s.expect(ChunkType::Shutdown);
  s.inject(shutdownAck());
  s.expect(ChunkType::ShutdownComplete);
  EXPECT_TRUE(s.closed);
  s.advance(200ms);
  heartbeatGetsAbortT(s);
}
