// ETSI TS 102 369 Duplicated Messages (DM) test purposes: nplab's
// sctp-dm-tests/*.pkt (BSD-2-Clause) on PacketScript. Map: README.md.
#include <gtest/gtest.h>

#include "etsi.h"

using namespace wa::sctp::test::etsi;

// INIT in COOKIE-WAIT (collision): INIT ACK with our original tag (§5.2.1).
TEST(Etsi, SCTP_DM_O_4_1) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  const uint32_t ours = s.localTag;
  s.inject(init(2, 1, 1, 0));
  const auto ack = InitChunkView::parse(s.expect(ChunkType::InitAck).chunk().view());
  EXPECT_EQ(ack->initiateTag, ours);
  EXPECT_EQ(s.assoc().state(), State::CookieWait);
}

// Duplicate INIT on an established association: INIT ACK, association untouched.
TEST(Etsi, SCTP_DM_O_4_2_1) {
  PacketScript s;
  s.establishPassive(1);
  s.advance(100ms);
  s.inject(init(1, 1, 1, 1));
  const auto ack = InitChunkView::parse(s.expect(ChunkType::InitAck).chunk().view());
  EXPECT_NE(ack->initiateTag, s.localTag);
  s.advance(100ms);
  s.inject(heartbeat(Bytes(8, 7)));
  const Sent h = s.expect(ChunkType::HeartbeatAck);
  EXPECT_EQ(h.chunk().value, tlv(kParamHeartbeatInfo, Bytes(8, 7)));
  s.advance(1s);
  peerCloses(s);
}

// INIT in SHUTDOWN-ACK-SENT: SHUTDOWN ACK again (§9.2).
TEST(Etsi, SCTP_DM_O_4_2_2) {
  PacketScript s;
  s.establishPassive(1);
  s.advance(1s);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::ShutdownAck);
  s.inject(init(2, 1, 1, 1));
  s.expect(ChunkType::ShutdownAck);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
}

// Duplicate INIT ACK in COOKIE-ECHOED: discarded (§5.2.3), COOKIE ECHO on T1.
TEST(Etsi, SCTP_DM_O_4_3) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.advance(100ms);
  s.inject(initAck(2, 1, 1, 1, {stateCookie4()}));
  s.expect(ChunkType::CookieEcho);
  s.advance(100ms);
  s.inject(initAck(2, 1, 1, 1, {stateCookie4()}));
  s.expect(ChunkType::CookieEcho, 900ms);
  s.advance(100ms);
  s.inject(cookieAck());
  EXPECT_TRUE(s.connected);
  weClose(s, 0);
}

// Duplicate COOKIE ACK when established: discarded. (The script's DATA
// round trip after it belongs to the data path, SCTP Task 4.)
TEST(Etsi, SCTP_DM_O_4_4) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.advance(100ms);
  s.inject(initAck(2, 1, 1, 1, {stateCookie4()}));
  s.expect(ChunkType::CookieEcho);
  s.advance(100ms);
  s.inject(cookieAck());
  s.advance(100ms);
  s.inject(cookieAck());
  s.expectNothingFor(100ms);
  EXPECT_EQ(s.connectedCount, 1);
  EXPECT_EQ(s.assoc().state(), State::Established);
  weClose(s, 0);
}

// SHUTDOWN collision: SHUTDOWN in SHUTDOWN-SENT gets SHUTDOWN ACK (§9.2).
TEST(Etsi, SCTP_DM_O_4_5) {
  PacketScript s;
  s.establishActive(1);
  s.shutdown();
  s.expect(ChunkType::Shutdown);
  s.advance(100ms);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::ShutdownAck);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
}

// SHUTDOWN in COOKIE-WAIT: discarded, INIT retransmitted.
TEST(Etsi, SCTP_DM_O_4_6_1) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::Init, 1s, 100ms);
  s.advance(100ms);
  s.inject(initAck(2, 1, 1, 1, {stateCookie4()}));
  s.expect(ChunkType::CookieEcho);
  s.advance(100ms);
  s.inject(cookieAck());
  weClose(s, 0);
}

// SHUTDOWN without an association: ABORT with T.
TEST(Etsi, SCTP_DM_O_4_6_2) {
  PacketScript s;
  s.advance(100ms);
  s.inject(shutdown(s.cumAck()), 1);
  const Sent a = s.expect(ChunkType::Abort);
  EXPECT_EQ(a.chunk().flags, kFlagT);
  EXPECT_EQ(a.header.vtag, 1u);
}

TEST(Etsi, SCTP_DM_O_4_6_3) {
  PacketScript s;
  s.establishActive(1);
  s.shutdown();
  s.expect(ChunkType::Shutdown);
  s.advance(100ms);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::ShutdownAck);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
}

// SHUTDOWN ACK in COOKIE-WAIT is out of the blue: SHUTDOWN COMPLETE with T.
TEST(Etsi, SCTP_DM_O_4_7_1) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.advance(100ms);
  s.inject(shutdownAck());
  const Sent c = s.expect(ChunkType::ShutdownComplete);
  EXPECT_EQ(c.chunk().flags, kFlagT);
  EXPECT_EQ(c.header.vtag, s.localTag);
}

// SHUTDOWN ACK when established: discarded.
TEST(Etsi, SCTP_DM_O_4_7_2) {
  PacketScript s;
  s.establishActive(1);
  s.advance(100ms);
  s.inject(shutdownAck());
  s.advance(1100ms);
  EXPECT_EQ(s.assoc().state(), State::Established);
  s.inject(heartbeat(Bytes(6, 1)));
  s.expect(ChunkType::HeartbeatAck);
  weClose(s, 0);
}

// SHUTDOWN ACK in SHUTDOWN-ACK-SENT (collision): SHUTDOWN COMPLETE (§9.2).
TEST(Etsi, SCTP_DM_O_4_7_3) {
  PacketScript s;
  s.establishPassive(1);
  s.advance(1s);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::ShutdownAck);
  s.advance(100ms);
  s.inject(shutdownAck());
  s.expect(ChunkType::ShutdownComplete);
  EXPECT_TRUE(s.closed);
}

// Forged COOKIE ECHO when established: discarded.
TEST(Etsi, SCTP_DM_O_4_8) {
  PacketScript s;
  s.establishActive(1);
  s.inject(cookieEcho({1, 2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}));
  s.advance(1100ms);
  EXPECT_EQ(s.connectedCount, 1);
  s.inject(heartbeat(Bytes(6, 1)));
  s.expect(ChunkType::HeartbeatAck);
  weClose(s, 0);
}

// SHUTDOWN COMPLETE in COOKIE-WAIT: discarded, INIT retransmitted.
TEST(Etsi, SCTP_DM_O_4_9) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(shutdownComplete());
  s.expect(ChunkType::Init, 1s);
}

// DATA in SHUTDOWN-ACK-SENT: discarded, SHUTDOWN ACK on T2.
TEST(Etsi, SCTP_DM_O_4_10) {
  PacketScript s;
  s.establishPassive(1);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::ShutdownAck);
  s.advance(200ms);
  s.inject(data(2, 0, 0, 0, Bytes(1000, 'd')));
  s.expect(ChunkType::ShutdownAck, 800ms);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
}
