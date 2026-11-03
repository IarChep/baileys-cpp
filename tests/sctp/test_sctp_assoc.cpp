// SCTP association setup and teardown (RFC 9260 §5, §9): our stack against
// itself on the virtual network, and the cookie / restart rules on PacketScript.
#include <gtest/gtest.h>

#include <algorithm>

#include "ours_endpoint.h"
#include "packet_script.h"

using namespace wa;
using namespace wa::sctp;
using namespace wa::sctp::test;

namespace {

struct Pair {
  VirtualNet net;
  OursEndpoint a, b;
  explicit Pair(uint64_t seed, double loss = 0) : net(seed) {
    net.attach(Side::A, a);
    net.attach(Side::B, b);
    net.setLink(Side::A, {.delay = 25ms, .loss = loss});
    net.setLink(Side::B, {.delay = 25ms, .loss = loss});
  }
  bool lost() const {
    return std::ranges::any_of(net.trace(), [](const Trace& t) { return t.fate == Fate::Lost; });
  }
};

}  // namespace

TEST(Sctp, HandshakeOursToOurs) {
  Pair p(1);
  p.a.assoc.connect(p.net.now());
  p.net.runFor(1s);
  EXPECT_EQ(p.a.connected, 1);
  EXPECT_EQ(p.b.connected, 1);
  EXPECT_EQ(p.a.assoc.state(), State::Established);
  EXPECT_EQ(p.b.assoc.state(), State::Established);
  EXPECT_EQ(p.net.trace().size(), 4u);  // INIT, INIT ACK, COOKIE ECHO, COOKIE ACK
  EXPECT_EQ(p.a.assoc.metrics().outboundStreams, 65535);
}

TEST(Sctp, HandshakeOursToOursUnderLoss) {
  for (uint64_t seed = 1; seed <= 20; ++seed) {
    Pair p(seed, 0.3);
    p.a.assoc.connect(p.net.now());
    p.net.runFor(2s);
    p.net.setLink(Side::A, {.delay = 25ms});
    p.net.setLink(Side::B, {.delay = 25ms});
    p.net.runFor(60s);
    ASSERT_EQ(p.a.connected, 1) << "seed " << seed;
    ASSERT_EQ(p.b.connected, 1) << "seed " << seed;
    if (p.lost()) EXPECT_GT(p.net.trace().size(), 4u) << "seed " << seed;
  }
}

// Both sides connect at once: the INIT collision of §5.2.1 / §5.2.4 B.
TEST(Sctp, SimultaneousConnect) {
  Pair p(3);
  p.a.assoc.connect(p.net.now());
  p.b.assoc.connect(p.net.now());
  p.net.runFor(2s);
  EXPECT_EQ(p.a.connected, 1);
  EXPECT_EQ(p.b.connected, 1);
  EXPECT_EQ(p.a.assoc.state(), State::Established);
  EXPECT_EQ(p.b.assoc.state(), State::Established);
}

TEST(Sctp, InitAdvertisesWebRtcProfile) {
  PacketScript s;
  s.connect();
  const Sent i = s.expect(ChunkType::Init);
  const auto v = InitChunkView::parse(i.chunk().view());
  ASSERT_TRUE(v);
  EXPECT_NE(v->initiateTag, 0u);
  EXPECT_EQ(v->outStreams, 65535);
  EXPECT_EQ(v->inStreams, 65535);
  EXPECT_EQ(v->aRwnd, 1024u * 1024u);
  const auto ext = initParam(i.chunk(), kParamSupportedExtensions);
  ASSERT_TRUE(ext);
  for (uint8_t t : {0x82, 0xc0, 0x40, 0xc2}) EXPECT_NE(std::ranges::find(*ext, t), ext->end()) << int(t);
  EXPECT_EQ(initParam(i.chunk(), kParamForwardTsnSupported), Bytes{});
}

TEST(Sctp, CookieTamperedOrStaleRejected) {
  PacketScript s;
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
  ASSERT_FALSE(s.lastCookie.empty());
  for (size_t i = 0; i < s.lastCookie.size(); i += 7) {  // every field and the MAC
    Bytes forged = s.lastCookie;
    forged[i] ^= 0x40;
    s.inject(cookieEcho(forged), s.lastInitAckTag);
    s.expectNothingFor(10ms);
  }
  EXPECT_FALSE(s.connected);
  s.advance(61s);
  s.echoCookie();
  const Sent e = s.expect(ChunkType::Error);
  const auto causes = tlvsOf(e.chunk().value);
  ASSERT_EQ(causes.size(), 1u);
  EXPECT_EQ(causes[0].first, static_cast<uint16_t>(Cause::StaleCookie));
  EXPECT_GT(be32(causes[0].second), 900'000u);  // > 0.9 s past its 60 s life, in µs
  EXPECT_FALSE(s.connected);
}

TEST(Sctp, ShutdownGraceful) {
  Pair p(5);
  p.a.assoc.connect(p.net.now());
  p.net.runFor(1s);
  ASSERT_EQ(p.b.connected, 1);
  p.a.assoc.shutdown(p.net.now());
  p.net.runFor(1s);
  EXPECT_TRUE(p.a.closed);
  EXPECT_TRUE(p.b.closed);
  EXPECT_EQ(p.a.assoc.state(), State::Closed);
  EXPECT_EQ(p.b.assoc.state(), State::Closed);
  EXPECT_FALSE(p.a.aborted);
  EXPECT_FALSE(p.b.aborted);
  EXPECT_FALSE(p.a.assoc.nextTimeout());
}

TEST(Sctp, AbortPropagates) {
  Pair p(7);
  p.a.assoc.connect(p.net.now());
  p.net.runFor(1s);
  p.b.assoc.abort("call ended", p.net.now());
  p.net.runFor(1s);
  ASSERT_TRUE(p.a.aborted);
  EXPECT_EQ(*p.a.aborted, "call ended");
  EXPECT_EQ(p.a.assoc.state(), State::Closed);
  EXPECT_EQ(p.b.assoc.state(), State::Closed);
}

// The peer restarts (new INIT, then COOKIE ECHO with our tie-tags): §5.2.4 A.
TEST(Sctp, PeerRestart) {
  PacketScript s;
  s.establishPassive(1);
  const uint32_t before = s.localTag;
  s.inject(init(5, 1, 1, 100));
  s.expect(ChunkType::InitAck);
  EXPECT_NE(s.lastInitAckTag, before);
  s.peerTag = 5;
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  EXPECT_EQ(s.connectedCount, 2);
  EXPECT_EQ(s.localTag, s.lastInitAckTag);
  s.inject(heartbeat(Bytes(4, 9)));
  s.expect(ChunkType::HeartbeatAck);  // carries the new peer tag (PacketScript checks)
  s.inject(heartbeat(Bytes(4, 9)), before);
  s.expectNothingFor(100ms);  // the old tag is gone
}

// A restart cookie arriving in SHUTDOWN-ACK-SENT: SHUTDOWN ACK + ERROR Cookie
// Received While Shutting Down, no restart (§5.2.4 A).
TEST(Sctp, RestartCookieWhileShuttingDown) {
  PacketScript s;
  s.establishPassive(1);
  s.inject(init(5, 1, 1, 100));
  s.expect(ChunkType::InitAck);
  s.inject(shutdown(s.cumAck()));
  s.expect(ChunkType::ShutdownAck);
  const uint32_t tag = s.localTag;
  s.echoCookie();
  const Sent p = s.expect(ChunkType::ShutdownAck);
  ASSERT_EQ(p.chunks.size(), 2u);
  EXPECT_EQ(p.chunk(1).type, ChunkType::Error);
  EXPECT_EQ(tlvsOf(p.chunk(1).value).at(0).first, static_cast<uint16_t>(Cause::CookieWhileShuttingDown));
  EXPECT_EQ(s.connectedCount, 1);
  EXPECT_EQ(s.assoc().state(), State::ShutdownAckSent);
  s.localTag = tag;
  s.inject(shutdownComplete());
  EXPECT_TRUE(s.closed);
}

// A late cookie from an earlier INIT ACK of the same peer: §5.2.4 C, discarded.
TEST(Sctp, LateCookieOfAnEarlierInitAckDiscarded) {
  PacketScript s;
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
  const Bytes first = s.lastCookie;
  const uint32_t firstTag = s.lastInitAckTag;
  s.inject(init(1, 1, 1, 1));
  s.expect(ChunkType::InitAck);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  s.inject(cookieEcho(first), firstTag);
  s.expectNothingFor(100ms);
  EXPECT_EQ(s.connectedCount, 1);
  s.inject(heartbeat(Bytes(4, 1)));
  s.expect(ChunkType::HeartbeatAck);
}

// The same cookie echoed twice (COOKIE ACK lost): §5.2.4 D, COOKIE ACK again, one association.
TEST(Sctp, DuplicateCookieEchoAcked) {
  PacketScript s;
  s.establishPassive(1);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  EXPECT_EQ(s.connectedCount, 1);
}

// Packets with an unknown chunk type follow its two high bits (§3.2).
TEST(Sctp, UnknownChunkTypes) {
  PacketScript s;
  s.establishPassive(1);
  // 0x3f (00): drop the packet - the HEARTBEAT after it is not processed.
  s.inject({{static_cast<ChunkType>(0x3f), 0, {1, 2, 3, 4}}, heartbeat({1})});
  s.expectNothingFor(10ms);
  // 0x7f (01): drop and report.
  s.inject({{static_cast<ChunkType>(0x7f), 0, {1, 2, 3, 4}}, heartbeat({2})});
  const Sent e = s.expect(ChunkType::Error);
  EXPECT_EQ(tlvsOf(e.chunk().value).at(0).first, static_cast<uint16_t>(Cause::UnrecognizedChunk));
  s.expectNothingFor(10ms);
  // 0xbf (10): skip.
  s.inject({{static_cast<ChunkType>(0xbf), 0, {1, 2, 3, 4}}, heartbeat({3})});
  s.expect(ChunkType::HeartbeatAck);
  // 0xff (11): skip and report - the report goes first, as the chunk came first.
  s.inject({{static_cast<ChunkType>(0xff), 0, {1, 2, 3, 4}}, heartbeat({4})});
  const Sent both = s.expect(ChunkType::Error);
  ASSERT_EQ(both.chunks.size(), 2u);
  EXPECT_EQ(both.chunk(1).type, ChunkType::HeartbeatAck);
}

// Cause lists whose lengths lie (fuzz_sctp_assoc's first findings): ignored, never read past.
TEST(Sctp, MalformedCauseListsAreNotWalked) {
  const Bytes zeroLength{0, 1, 0, 0}, pastEnd{0, 3, 0, 40, 1, 2};
  for (const Bytes& bad : {zeroLength, pastEnd}) {
    PacketScript closed;  // out of the blue: ERROR scanned for a Stale Cookie cause
    closed.inject({{ChunkType::Error, 0, bad}}, 7);
    closed.expect(ChunkType::Abort);

    PacketScript echoed;  // COOKIE-ECHOED: ERROR scanned for a Stale Cookie cause
    echoed.connect();
    echoed.expect(ChunkType::Init);
    echoed.inject(initAck(2, 1, 1, 1, {stateCookie4()}));
    echoed.expect(ChunkType::CookieEcho);
    echoed.inject({{ChunkType::Error, 0, bad}});
    EXPECT_EQ(echoed.assoc().state(), State::CookieEchoed);

    PacketScript up;  // ABORT's causes give the reason
    up.establishPassive(1);
    up.inject({{ChunkType::Abort, 0, bad}});
    EXPECT_TRUE(up.aborted);
  }
}

// fuzz_sctp_pair: our own INIT / INIT ACK reflected back (both ports 5000) made an
// association with ourselves. Both carry our own tag as Initiate Tag - a peer picks
// that by chance once in 2^32 - and are discarded.
TEST(Sctp, ReflectedHandshakeIgnored) {
  PacketScript s;
  s.connect();
  const Sent init = s.expect(ChunkType::Init);
  s.assoc().handleInbound(init.bytes, s.now());
  s.expectNothingFor(10ms);
  EXPECT_EQ(s.assoc().state(), State::CookieWait);

  PacketScript passive;  // an INIT ACK of ours, reflected while we are in COOKIE-WAIT
  passive.connect();
  passive.expect(ChunkType::Init);
  PacketBuilder b(5000, 5000, passive.localTag);
  b.add(InitChunk{.ack = true,
                  .initiateTag = passive.localTag,
                  .aRwnd = 1500,
                  .outStreams = 1,
                  .inStreams = 1,
                  .initialTsn = 1,
                  .params = {{kParamStateCookie, {1, 2, 3, 4}}}});
  passive.assoc().handleInbound(b.finish(), passive.now());
  passive.expectNothingFor(10ms);
  EXPECT_EQ(passive.assoc().state(), State::CookieWait);
}
