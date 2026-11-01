// ETSI TS 102 369 Invalid Message Handling (IMH) test purposes: nplab's
// sctp-imh-tests/*.pkt (BSD-2-Clause) on PacketScript. Map: README.md.
#include <gtest/gtest.h>

#include "etsi.h"

using namespace wa::sctp::test::etsi;

// INIT shorter than its fixed part: discarded.
TEST(Etsi, SCTP_IMH_I_3_1) {
  PacketScript s;
  s.injectBody(0, {0x01, 0x00, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04});
  s.expectNothingFor(100ms);
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
}

// Malformed INIT ACK: ABORT (T bit: the peer's tag is unknown) with Protocol
// Violation. The script's last INIT is FreeBSD retrying after reporting
// ECONNREFUSED; the TP ends at the ABORT.
TEST(Etsi, SCTP_IMH_I_3_2) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.connect();
  s.expect(ChunkType::Init);
  s.injectBody(s.localTag, {0x02, 0x00, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04});
  const Sent a = s.expect(ChunkType::Abort);
  EXPECT_EQ(a.chunk().flags, kFlagT);
  EXPECT_EQ(a.header.vtag, s.localTag);
  EXPECT_EQ(firstCause(a), Cause::ProtocolViolation);
  EXPECT_TRUE(s.aborted);
}

// COOKIE ECHO with the wrong verification tag: discarded.
TEST(Etsi, SCTP_IMH_I_3_3) {
  PacketScript s;
  s.advance(100ms);
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
  s.inject(cookieEcho(s.lastCookie), 3);
  s.expectNothingFor(100ms);
  EXPECT_FALSE(s.connected);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  s.advance(200ms);
  weClose(s, 0);
}

// Bad CRC32C: discarded.
TEST(Etsi, SCTP_IMH_I_3_4) {
  PacketScript s;
  s.advance(100ms);
  s.inject({init(1, 1, 1, 1)}, 0, true);
  s.expectNothingFor(100ms);
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
}

// COOKIE ECHO with a forged cookie: discarded.
TEST(Etsi, SCTP_IMH_I_3_5) {
  PacketScript s;
  s.advance(100ms);
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
  s.localTag = s.lastInitAckTag;
  s.inject(cookieEcho({1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4}));
  s.expectNothingFor(100ms);
  EXPECT_FALSE(s.connected);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  s.advance(200ms);
  weClose(s, 0);
}

// Cookie echoed after its lifetime (60 s): ERROR Stale Cookie, staleness in µs.
TEST(Etsi, SCTP_IMH_I_3_6) {
  PacketScript s;
  s.advance(100ms);
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
  s.advance(65s);
  s.echoCookie();
  const Sent e = s.expect(ChunkType::Error);
  const auto causes = tlvsOf(e.chunk().value);
  ASSERT_EQ(causes.size(), 1u);
  EXPECT_EQ(causes[0].first, static_cast<uint16_t>(Cause::StaleCookie));
  EXPECT_EQ(be32(causes[0].second), 5'000'000u);
  EXPECT_FALSE(s.connected);
}

// ABORT with the wrong verification tag: discarded.
TEST(Etsi, SCTP_IMH_I_3_7) {
  PacketScript s;
  s.advance(100ms);
  s.establishPassive(1);
  s.advance(200ms);
  s.inject(abortChunk(), 3);
  s.advance(100ms);
  EXPECT_FALSE(s.aborted);
  EXPECT_EQ(s.assoc().state(), State::Established);
  s.advance(200ms);
  weClose(s, 0);
}

// A chunk whose length runs past the packet: the packet is discarded; a
// SHUTDOWN ACK without an association gets SHUTDOWN COMPLETE with T (§8.4 rule 5).
TEST(Etsi, SCTP_IMH_I_3_8) {
  PacketScript s;
  s.advance(1s);
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
  s.advance(1s);
  s.injectBody(0, {0x01, 0x00, 0x00, 0x60});
  s.expectNothingFor(1s);
  s.inject(shutdownAck(), s.lastInitAckTag);
  const Sent c = s.expect(ChunkType::ShutdownComplete);
  EXPECT_EQ(c.chunk().flags, kFlagT);
  EXPECT_EQ(c.header.vtag, s.lastInitAckTag);
}

// SHUTDOWN ACK with the wrong tag: discarded, SHUTDOWN retransmitted.
TEST(Etsi, SCTP_IMH_I_3_9) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishPassive(1);
  s.shutdown();
  s.expect(ChunkType::Shutdown);
  s.inject(shutdownAck(), 3);
  s.expect(ChunkType::Shutdown, 100ms);
  s.inject(shutdownAck());
  s.expect(ChunkType::ShutdownComplete);
  EXPECT_TRUE(s.closed);
}

// SHUTDOWN COMPLETE with the wrong tag: discarded, SHUTDOWN ACK retransmitted.
TEST(Etsi, SCTP_IMH_I_3_10) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.establishPassive(1);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::ShutdownAck);
  s.inject(shutdownComplete(), 3);
  s.expect(ChunkType::ShutdownAck, 100ms);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
}
