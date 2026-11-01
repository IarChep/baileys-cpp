// ETSI TS 102 369 Association Termination (AT) test purposes: nplab's
// sctp-at-tests/*.pkt (BSD-2-Clause) on PacketScript. Map: README.md.
#include <gtest/gtest.h>

#include "etsi.h"

using namespace wa::sctp::test::etsi;

TEST(Etsi, SCTP_AT_I_2_3) { GTEST_SKIP() << "needs the data path (SCTP Task 4)"; }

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

TEST(Etsi, SCTP_AT_I_2_7_2) { GTEST_SKIP() << "needs the data path (SCTP Task 4)"; }
TEST(Etsi, SCTP_AT_I_2_7_3) { GTEST_SKIP() << "needs the data path (SCTP Task 4)"; }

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

TEST(Etsi, SCTP_AT_I_2_8) { GTEST_SKIP() << "needs the data path (SCTP Task 4)"; }
TEST(Etsi, SCTP_AT_I_2_9) { GTEST_SKIP() << "needs the data path (SCTP Task 4)"; }
TEST(Etsi, SCTP_AT_I_2_10) { GTEST_SKIP() << "needs the data path (SCTP Task 4)"; }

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

TEST(Etsi, SCTP_AT_V_2_14) { GTEST_SKIP() << "needs the data path (SCTP Task 4)"; }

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
