// ETSI TS 102 369 Association Setup (AS) test purposes: nplab's
// ETSI-SCTP-Conformance-Testsuite sctp-as-tests/*.pkt (BSD-2-Clause,
// (c) 2015 J. Cordes, N. Frenking, J. Hoelscher, M. Tuexen) on PacketScript.
// Map and N/A reasons: README.md.
#include <gtest/gtest.h>

#include "etsi.h"

using namespace wa::sctp::test::etsi;

// Active setup, graceful close.
TEST(Etsi, SCTP_AS_V_1_1_1) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 3, {stateCookie4()}));
  EXPECT_EQ(s.expect(ChunkType::CookieEcho).chunk().value, (Bytes{0xc0, 0x0c, 0x1e, 0x00}));
  s.inject(cookieAck());
  EXPECT_TRUE(s.connected);
  s.shutdown();
  EXPECT_EQ(be32(s.expect(ChunkType::Shutdown).chunk().value), 2u);
  s.advance(100ms);
  s.inject(shutdownAck());
  s.expect(ChunkType::ShutdownComplete);
  EXPECT_TRUE(s.closed);
}

// Passive setup, the peer closes.
TEST(Etsi, SCTP_AS_V_1_1_2) {
  PacketScript s;
  s.establishPassive(1);
  peerCloses(s);
}

// INIT retransmitted on T1-init expiry.
TEST(Etsi, SCTP_AS_I_1_2_1) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.connect();
  s.expect(ChunkType::Init);
  s.expect(ChunkType::Init, 100ms);
  s.advance(100ms);
  s.inject(initAck(2, 1, 1, 3, {stateCookie4()}));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  weClose(s, 2);
}

// COOKIE ECHO retransmitted on T1-cookie expiry.
TEST(Etsi, SCTP_AS_I_1_2_2) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 2, {stateCookie4()}));
  s.expect(ChunkType::CookieEcho);
  s.expect(ChunkType::CookieEcho, 100ms);
  s.inject(cookieAck());
  weClose(s, 1);
}

// INIT given up after Max.Init.Retransmits (8) with exponential back-off.
TEST(Etsi, SCTP_AS_I_1_3_1) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.connect();
  s.expect(ChunkType::Init);
  for (int ms : {100, 200, 400, 800, 800, 800, 800, 800}) s.expect(ChunkType::Init, std::chrono::milliseconds(ms));
  s.expectNothingFor(1000ms);
  EXPECT_TRUE(s.aborted);
  EXPECT_EQ(s.assoc().state(), State::Closed);
}

// COOKIE ECHO given up likewise (no ABORT: the FreeBSD-only line is not part of the TP).
TEST(Etsi, SCTP_AS_I_1_3_2) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 3, {stateCookie4()}));
  s.expect(ChunkType::CookieEcho);
  for (int ms : {100, 200, 400, 800, 800, 800, 800, 800})
    s.expect(ChunkType::CookieEcho, std::chrono::milliseconds(ms));
  s.expectNothingFor(1000ms);
  EXPECT_TRUE(s.aborted);
  EXPECT_EQ(s.assoc().state(), State::Closed);
}

// Address parameters in INIT are accepted (single-homed: not used).
TEST(Etsi, SCTP_AS_V_1_6_1) {
  PacketScript s;
  s.inject(
      init(1, 1, 1, 0, {cookiePreservative(12345), supportedAddressTypes({5, 6}), ipv6Param(), ipv4Param(1, 1, 1, 1)}));
  s.expect(ChunkType::InitAck);
  s.advance(100ms);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  peerClosesWithTBit(s);
}

TEST(Etsi, SCTP_AS_V_1_6_2) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 3, {stateCookie4(), ipv6Param(), ipv4Param(1, 1, 1, 1)}));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  weClose(s, 2);
}

// Outbound streams: min(ours, peer's MIS).
TEST(Etsi, SCTP_AS_V_1_7_1) {
  Options o;
  o.outboundStreams = 2;
  PacketScript s(o);
  s.inject(init(1, 100, 1, 0));
  const auto ack = InitChunkView::parse(s.expect(ChunkType::InitAck).chunk().view());
  EXPECT_EQ(ack->outStreams, 1);
  s.advance(100ms);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  EXPECT_EQ(s.assoc().metrics().outboundStreams, 1);
  peerClosesWithTBit(s);
}

TEST(Etsi, SCTP_AS_V_1_7_3) {
  Options o;
  o.outboundStreams = 2;
  o.maxInboundStreams = 1;
  PacketScript s(o);
  s.connect();
  const auto i = InitChunkView::parse(s.expect(ChunkType::Init).chunk().view());
  EXPECT_EQ(i->outStreams, 2);
  EXPECT_EQ(i->inStreams, 1);
  s.inject(initAck(2, 1, 1, 3, {stateCookie4()}));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  EXPECT_EQ(s.assoc().metrics().outboundStreams, 1);
  weClose(s, 2);
}

TEST(Etsi, SCTP_AS_V_1_7_5) {
  Options o;
  o.outboundStreams = 2;
  o.maxInboundStreams = 2;
  PacketScript s(o);
  s.inject(init(1, 2, 2, 0));
  const auto ack = InitChunkView::parse(s.expect(ChunkType::InitAck).chunk().view());
  EXPECT_EQ(ack->outStreams, 2);
  EXPECT_EQ(ack->inStreams, 2);
  s.advance(100ms);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  EXPECT_EQ(s.assoc().metrics().outboundStreams, 2);
  EXPECT_EQ(s.assoc().metrics().inboundStreams, 2);
  peerCloses(s);
}

// OS = 0 in INIT / INIT ACK: ABORT with Invalid Mandatory Parameter.
TEST(Etsi, SCTP_AS_I_1_7_2) {
  PacketScript s;
  s.inject(init(1, 0, 1, 0));
  const Sent a = s.expect(ChunkType::Abort);
  EXPECT_EQ(a.chunk().flags, 0);
  EXPECT_EQ(a.header.vtag, 1u);
  EXPECT_EQ(firstCause(a), Cause::InvalidMandatoryParameter);
}

TEST(Etsi, SCTP_AS_I_1_7_4) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 0, 1, 3, {stateCookie4()}));
  EXPECT_EQ(firstCause(s.expect(ChunkType::Abort)), Cause::InvalidMandatoryParameter);
  EXPECT_TRUE(s.aborted);
}

// Unrecognized INIT parameters: the two high bits of the type (§3.2.1).
TEST(Etsi, SCTP_AS_I_1_8_1) { expectUnrecognizedReported({0xc0cc, 0xc0cc, 0xc0cc}, {0, 1, 2}); }
TEST(Etsi, SCTP_AS_I_1_8_2) {  // 00: stop, report nothing more
  expectUnrecognizedReported({0xc0cc, 0x00cc, 0xc0cc}, {0});
}
TEST(Etsi, SCTP_AS_I_1_8_3) {  // 01: stop and report
  expectUnrecognizedReported({0xc0cc, 0x40cc, 0xc0cc}, {0, 1});
}
TEST(Etsi, SCTP_AS_I_1_8_4) {  // 10: skip silently
  expectUnrecognizedReported({0xc0cc, 0x80cc, 0xc0cc}, {0, 2});
}

// INIT on an established association: INIT ACK with a new tag (§5.2.2).
TEST(Etsi, SCTP_AS_O_1_9_1) {
  PacketScript s;
  s.inject(init(1, 1, 1, 0));
  s.expect(ChunkType::InitAck);
  s.advance(100ms);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  s.advance(200ms);
  s.inject(init(3, 1, 1, 0));
  const auto ack = InitChunkView::parse(s.expect(ChunkType::InitAck).chunk().view());
  EXPECT_NE(ack->initiateTag, s.localTag);
  EXPECT_EQ(s.assoc().state(), State::Established);
}

// ... unless it brings new addresses: ABORT (§5.2.2).
TEST(Etsi, SCTP_AS_O_1_9_2) {
  PacketScript s;
  s.inject(init(1, 1, 1, 0));
  s.expect(ChunkType::InitAck);
  s.advance(100ms);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  s.advance(200ms);
  s.inject(init(3, 1, 1, 0, {ipv4Param(1, 1, 1, 1)}));
  const Sent a = s.expect(ChunkType::Abort);
  EXPECT_EQ(a.chunk().flags, 0);
  EXPECT_EQ(a.header.vtag, 3u);
  EXPECT_EQ(firstCause(a), Cause::RestartWithNewAddresses);
  EXPECT_EQ(s.assoc().state(), State::Established);
}

TEST(Etsi, SCTP_AS_V_1_10_1) {
  PacketScript s;
  s.establishPassive(1);
  peerCloses(s);
}

TEST(Etsi, SCTP_AS_V_1_10_2) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 3, {stateCookie4()}));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  weClose(s, 2);
}

// Address parameters are accepted and data flows (single-homed).
TEST(Etsi, SCTP_AS_V_1_11_1) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.inject(init(1, 1, 1, 1, {ipv4Param(1, 1, 1, 1), ipv4Param(2, 2, 2, 2)}));
  s.expect(ChunkType::InitAck);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  s.expect(ChunkType::Data, 100ms);
  s.inject(sack(s.cumAck(1), 1500));
  s.inject(shutdown(s.cumAck(1)));
  s.expect(ChunkType::ShutdownAck);
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
}

TEST(Etsi, SCTP_AS_V_1_11_2) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 1, {stateCookie4(), ipv4Param(1, 1, 1, 1), ipv4Param(2, 2, 2, 2)}));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 'w')), Error::None);
  s.expect(ChunkType::Data);
  s.expect(ChunkType::Data, 100ms);
  s.inject(sack(s.cumAck(1), 1500));
  weClose(s, 0);
}

// Host Name Address: ABORT with Unresolvable Address (RFC 9260 §5.1.2: MUST NOT be sent, MAY abort).
TEST(Etsi, SCTP_AS_V_1_12_1) {
  PacketScript s;
  s.inject(init(1, 1, 1, 0, {hostNameParam()}));
  const Sent a = s.expect(ChunkType::Abort);
  EXPECT_EQ(a.chunk().flags, 0);
  EXPECT_EQ(a.header.vtag, 1u);
  const auto causes = tlvsOf(a.chunk().value);
  ASSERT_EQ(causes.size(), 1u);
  EXPECT_EQ(causes[0].first, static_cast<uint16_t>(Cause::UnresolvableAddress));
  EXPECT_EQ(causes[0].second, hostNameParam());
}

TEST(Etsi, SCTP_AS_I_1_12_2) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 3, {stateCookie4(), hostNameParam()}));
  EXPECT_EQ(firstCause(s.expect(ChunkType::Abort)), Cause::UnresolvableAddress);
  EXPECT_TRUE(s.aborted);
}

TEST(Etsi, SCTP_AS_V_1_13_1) {
  PacketScript s;
  s.inject(init(1, 1, 1, 0, {supportedAddressTypes({5, 6})}));
  s.expect(ChunkType::InitAck);
  s.advance(100ms);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  peerClosesWithTBit(s);
}

TEST(Etsi, SCTP_AS_I_1_13_2) {
  PacketScript s;
  s.inject(init(1, 1, 1, 0, {supportedAddressTypes({6})}));
  s.expect(ChunkType::InitAck);
}

// Initiate Tag 0: INIT discarded silently (RFC 9260 §3.3.2), INIT ACK aborts (§3.3.3).
TEST(Etsi, SCTP_AS_I_1_14_1) {
  PacketScript s;
  s.inject(init(0, 1, 1, 0));
  s.expectNothingFor(1000ms);
  s.inject(init(1, 1, 1, 0));
  s.expect(ChunkType::InitAck);
}

TEST(Etsi, SCTP_AS_I_1_14_2) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(0, 1, 1, 3, {stateCookie4()}));
  EXPECT_EQ(firstCause(s.expect(ChunkType::Abort)), Cause::InvalidMandatoryParameter);
  EXPECT_TRUE(s.aborted);
}

TEST(Etsi, SCTP_AS_I_1_15) {
  PacketScript s(rtoInfo(100, 800, 100));
  s.connect();
  s.expect(ChunkType::Init);
  s.expect(ChunkType::Init, 100ms);
}
