// ETSI TS 102 369 Error (E) test purposes: nplab's sctp-e-tests/*.pkt
// (BSD-2-Clause) on PacketScript. Map: README.md.
#include <gtest/gtest.h>

#include "etsi.h"

using namespace wa::sctp::test::etsi;

TEST(Etsi, SCTP_E_I_6_3) { GTEST_SKIP() << "needs the data path (SCTP Task 4)"; }

// INIT ACK without a State Cookie: ABORT with Missing Mandatory Parameter.
TEST(Etsi, SCTP_E_I_6_4) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 1, {}));
  const Sent a = s.expect(ChunkType::Abort);
  EXPECT_EQ(a.chunk().flags, 0);
  const auto causes = tlvsOf(a.chunk().value);
  ASSERT_EQ(causes.size(), 1u);
  EXPECT_EQ(causes[0].first, static_cast<uint16_t>(Cause::MissingMandatoryParameter));
  EXPECT_EQ(causes[0].second, (Bytes{0, 0, 0, 1, 0, 7}));
  EXPECT_TRUE(s.aborted);
}

// Unrecognized INIT ACK parameter (11): reported in an ERROR bundled with the COOKIE ECHO.
TEST(Etsi, SCTP_E_I_6_5) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 1, {tlv(0xc00c, {0x01}), stateCookie4()}));
  const Sent p = s.expect(ChunkType::CookieEcho);
  ASSERT_EQ(p.chunks.size(), 2u);
  EXPECT_EQ(p.chunk(1).type, ChunkType::Error);
  const auto causes = tlvsOf(p.chunk(1).value);
  ASSERT_EQ(causes.size(), 1u);
  EXPECT_EQ(causes[0].first, static_cast<uint16_t>(Cause::UnrecognizedParameters));
  EXPECT_EQ(causes[0].second, tlv(0xc00c, {0x01}));
  s.inject(cookieAck());
  weClose(s, 0);
}

// ERROR bundled after COOKIE ECHO: the association still comes up.
TEST(Etsi, SCTP_E_I_6_6) {
  PacketScript s;
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
  s.echoCookie({errorChunk({cause(Cause::UnrecognizedParameters, tlv(kParamForwardTsnSupported, {}))})});
  s.expect(ChunkType::CookieAck);
  s.advance(1s);
  peerCloses(s);
}

// Stale Cookie in COOKIE-ECHOED: a new INIT, same tag, asking for a longer cookie life (§5.2.6).
TEST(Etsi, SCTP_E_O_6_1) {
  PacketScript s;
  s.connect();
  const uint32_t ours = InitChunkView::parse(s.expect(ChunkType::Init).chunk().view())->initiateTag;
  s.advance(500ms);
  s.inject(initAck(2, 1, 1, 1, {stateCookie4()}));
  s.expect(ChunkType::CookieEcho);
  s.advance(500ms);
  s.inject(errorChunk({cause(Cause::StaleCookie, {0x00, 0x0f, 0x42, 0x40})}));
  const Sent i = s.expect(ChunkType::Init);
  EXPECT_EQ(InitChunkView::parse(i.chunk().view())->initiateTag, ours);
  const auto preservative = initParam(i.chunk(), kParamCookiePreservative);
  ASSERT_TRUE(preservative);
  EXPECT_GE(be32(*preservative), 1000u);
  EXPECT_EQ(s.assoc().state(), State::CookieWait);
}

TEST(Etsi, SCTP_E_O_6_2) { GTEST_SKIP() << "needs the data path (SCTP Task 4)"; }
