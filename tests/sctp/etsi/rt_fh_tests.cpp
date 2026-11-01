// ETSI TS 102 369 Retransmission Timer (RT) and Fault Handling (FH) test
// purposes: nplab's sctp-{rt,fh}-tests/*.pkt (BSD-2-Clause) on PacketScript.
// Map: README.md.
#include <gtest/gtest.h>

#include "etsi.h"

using namespace wa::sctp::test::etsi;

namespace {

// T3 retransmissions doubling from RTO.Initial to RTO.Max.
void t3BacksOff() {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  for (int ms : {100, 200, 400, 800, 800}) s.expect(ChunkType::Data, std::chrono::milliseconds(ms));
}

// Retransmitted until Association.Max.Retrans (10) is exceeded, then ABORT.
void retransmitsThenAborts(PacketScript& s) {
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  for (int i = 0; i < 10; ++i) s.expect(ChunkType::Data, 0ms, 201ms);
  const Sent a = s.expect(ChunkType::Abort, 0ms, 201ms);
  EXPECT_EQ(a.chunk().flags, 0);
  EXPECT_TRUE(s.aborted);
  s.advance(100ms);
  heartbeatGetsAbortT(s);
}

}  // namespace

TEST(Etsi, SCTP_RT_I_11_1) { t3BacksOff(); }
TEST(Etsi, SCTP_RT_I_11_2) { t3BacksOff(); }
TEST(Etsi, SCTP_RT_I_11_3) { GTEST_SKIP() << "N/A: alternates two destination addresses (multi-homing)"; }

TEST(Etsi, SCTP_FH_I_5_1_1) {
  PacketScript s(rtoInfo(100, 200, 50));
  s.establishPassive(1);
  retransmitsThenAborts(s);
}

// A SACK in between resets the error counter: the second message gets ten retransmissions of its own.
TEST(Etsi, SCTP_FH_I_5_1_2) {
  PacketScript s(rtoInfo(100, 200, 50));
  s.establishPassive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  for (int i = 0; i < 3; ++i) s.expect(ChunkType::Data, 0ms, 201ms);
  s.inject(sack(s.cumAck(1), 1500));
  retransmitsThenAborts(s);
}

// Out of the blue (§8.4).
TEST(Etsi, SCTP_FH_O_5_3_1) {  // DATA: ABORT with T
  PacketScript s;
  s.inject(data(1, 0, 1, 0, Bytes(1000, 'd')), 1);
  const Sent a = s.expect(ChunkType::Abort);
  EXPECT_EQ(a.chunk().flags, kFlagT);
  EXPECT_EQ(a.header.vtag, 1u);
}

TEST(Etsi, SCTP_FH_O_5_3_2) {  // ABORT: ignored; SHUTDOWN ACK: SHUTDOWN COMPLETE with T
  PacketScript s;
  s.inject(abortChunk(), 1);
  s.expectNothingFor(10ms);
  s.inject(shutdownAck(), 1);
  const Sent c = s.expect(ChunkType::ShutdownComplete);
  EXPECT_EQ(c.chunk().flags, kFlagT);
  EXPECT_EQ(c.header.vtag, 1u);
}

TEST(Etsi, SCTP_FH_O_5_3_3) {
  PacketScript s;
  s.inject(shutdownAck(), 1);
  const Sent c = s.expect(ChunkType::ShutdownComplete);
  EXPECT_EQ(c.chunk().flags, kFlagT);
  EXPECT_EQ(c.header.vtag, 1u);
}

TEST(Etsi, SCTP_FH_O_5_3_4) {  // SHUTDOWN COMPLETE: ignored
  PacketScript s;
  s.inject(shutdownComplete(), 1);
  s.expectNothingFor(10ms);
  s.inject(shutdownAck(), 2);
  const Sent c = s.expect(ChunkType::ShutdownComplete);
  EXPECT_EQ(c.chunk().flags, kFlagT);
  EXPECT_EQ(c.header.vtag, 2u);
}

TEST(Etsi, SCTP_FH_O_5_3_5) { GTEST_SKIP() << "N/A: a multicast source address needs an IP layer (none here)"; }

TEST(Etsi, SCTP_FH_V_5_2) {
  PacketScript s;
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
  s.advance(100ms);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  s.inject(heartbeat({1, 2, 3, 4}));
  EXPECT_EQ(s.expect(ChunkType::HeartbeatAck).chunk().value, tlv(kParamHeartbeatInfo, {1, 2, 3, 4}));
  peerCloses(s);
}
