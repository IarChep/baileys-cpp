// SCTP retransmission timer, congestion control and path supervision
// (RFC 9260 §6.3, §7, §8): RTO arithmetic, cwnd evolution checked against a
// model written from the RFC text, zero-window probing, backpressure,
// heartbeats and the association error counter.
#include <gtest/gtest.h>

#include <algorithm>

#include "ours_endpoint.h"
#include "packet_script.h"
#include "sctp/rto.h"

using namespace wa;
using namespace wa::sctp;
using namespace wa::sctp::test;
using us = std::chrono::microseconds;

namespace {

struct Pair {
  VirtualNet net;
  OursEndpoint a, b;
  Pair(uint64_t seed, VirtualNet::Link link, const Options& o = {}) : net(seed), a(o), b(o) {
    net.attach(Side::A, a);
    net.attach(Side::B, b);
    net.setLink(Side::A, link);
    net.setLink(Side::B, link);
    a.assoc.connect(net.now());
    net.runFor(2s);
  }
  size_t count(ChunkType t) const {
    size_t n = 0;
    for (const Trace& tr : net.trace())
      if (const auto p = PacketView::parse(tr.data, false))
        for (const ChunkView& c : p->chunks()) n += c.type == t;
    return n;
  }
};

}  // namespace

// §6.3.1 C1-C7, values computed by hand from the formulas.
TEST(Rto, Rfc9260Section6_3_1) {
  RtoEstimator r(1000ms, 200ms, 60s);
  EXPECT_EQ(r.rto(), us(1'000'000));  // C1: RTO.Initial
  r.sample(100ms);                    // C2: SRTT = R, RTTVAR = R/2
  EXPECT_EQ(r.srtt(), us(100'000));
  EXPECT_EQ(r.rttvar(), us(50'000));
  EXPECT_EQ(r.rto(), us(300'000));
  r.sample(200ms);  // C3: RTTVAR = 3/4 * 50 + 1/4 * |100 - 200|, SRTT = 7/8 * 100 + 1/8 * 200
  EXPECT_EQ(r.rttvar(), us(62'500));
  EXPECT_EQ(r.srtt(), us(112'500));
  EXPECT_EQ(r.rto(), us(362'500));
  r.sample(50ms);  // RTTVAR = 3/4 * 62.5 + 1/4 * 62.5, SRTT = 7/8 * 112.5 + 50/8 = 104.6875 ms
  EXPECT_EQ(r.rttvar(), us(62'500));
  EXPECT_EQ(r.srtt(), us(104'687));
  EXPECT_EQ(r.rto(), us(354'687));
  RtoEstimator fast(1000ms, 200ms, 60s);
  fast.sample(1ms);
  EXPECT_EQ(fast.rto(), us(200'000));  // C6: RTO.Min
  for (int i = 0; i < 20; ++i) fast.backoff();
  EXPECT_EQ(fast.rto(), us(60'000'000));  // E2 + C7: doubled up to RTO.Max
}

TEST(Sctp, RttMeasuredOnTheWire) {
  Pair p(1, {.delay = 25ms});
  for (int i = 0; i < 20; ++i) {
    ASSERT_EQ(p.a.assoc.send(0, Ppid::Binary, Bytes(500, 1)), Error::None);
    p.net.runFor(300ms);
  }
  const auto m = p.a.assoc.metrics();
  // 50 ms round trip, plus the receiver's delayed SACK on some samples.
  EXPECT_GE(m.srtt, us(50'000));
  EXPECT_LE(m.srtt, us(250'000));
  EXPECT_LT(m.rto, us(1'000'000));
}

// §7.2.3: on T3 expiry ssthresh = max(cwnd/2, 4 MTU), cwnd = 1 MTU.
TEST(Sctp, T3ExpiryCollapsesCwndToOneMtu) {
  PacketScript s;
  s.establishActive(1);
  const uint32_t before = s.assoc().metrics().cwnd;
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(500, 1)), Error::None);
  s.expect(ChunkType::Data);
  s.expect(ChunkType::Data, 1s);  // T3 at RTO.Initial
  EXPECT_EQ(s.assoc().metrics().cwnd, 1200u);
  EXPECT_EQ(s.assoc().metrics().ssthresh, std::max<uint32_t>(before / 2, 4 * 1200));
  EXPECT_EQ(s.assoc().metrics().rto, us(2'000'000));  // backed off
}

// §7.2.1 / §7.2.2 against an independent model of the RFC rules: the peer
// acknowledges one chunk per SACK; the sender sends whatever cwnd allows.
TEST(Sctp, SlowStartThenCongestionAvoidance) {
  constexpr uint32_t kMtu = 1200, kChunk = 1000, kSsthresh = 20000;
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 1, {stateCookie4()}, kSsthresh));  // ssthresh = the peer's a_rwnd
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  for (int i = 0; i < 400; ++i) ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(kChunk, 1)), Error::None);

  // The model.
  uint32_t cwnd = std::min(4 * kMtu, std::max(2 * kMtu, 4380u)), pba = 0, flight = 0, peerRwnd = kSsthresh;
  const auto modelSends = [&] {
    uint32_t n = 0;
    while (flight < cwnd && (kChunk <= (peerRwnd > flight ? peerRwnd - flight : 0) || flight == 0)) {
      flight += kChunk;
      ++n;
    }
    return n;
  };
  const auto modelAck = [&] {
    const bool full = flight >= cwnd;
    flight -= kChunk;
    if (cwnd <= kSsthresh) {
      if (full) cwnd += std::min(kChunk, kMtu);
    } else {
      pba += kChunk;
      if (pba >= cwnd && full) {
        pba -= cwnd;
        cwnd += kMtu;
      } else if (pba > cwnd) {
        pba = cwnd;
      }
    }
    if (flight == 0) pba = 0;
  };

  uint32_t acked = 0;
  bool sawAvoidance = false;
  for (int round = 0; round < 200; ++round) {
    // One DATA chunk per packet (2 x 1016 bytes do not fit in 1200): count the packets sent.
    const uint64_t before = s.assoc().metrics().txPackets;
    s.discardSent();
    const auto sent = static_cast<uint32_t>(s.assoc().metrics().txPackets - before);
    ASSERT_EQ(sent, modelSends()) << "round " << round;
    ++acked;
    s.inject(sack(s.cumAck(acked), kSsthresh));
    modelAck();
    ASSERT_EQ(s.assoc().metrics().cwnd, cwnd) << "round " << round;
    sawAvoidance |= cwnd > kSsthresh;
  }
  EXPECT_TRUE(sawAvoidance);
}

// Review Focus 3: a_rwnd 0 forever - one probe at a time on T3, backing off, never aborting
// while the peer keeps answering; data flows again when the window opens.
TEST(Sctp, ZeroWindowProbe) {
  PacketScript s;
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 1)), Error::None);
  s.expect(ChunkType::Data);
  s.inject(sack(s.cumAck(1), 0));
  for (int i = 0; i < 3; ++i) ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 2)), Error::None);
  const Sent probe = s.expect(ChunkType::Data);
  EXPECT_EQ(probe.chunks.size(), 1u);
  s.inject(sack(s.cumAck(1), 0));
  Clock::duration last{};
  auto at = s.now();
  for (int i = 0; i < 30; ++i) {  // far beyond Association.Max.Retrans
    const Sent p = s.expect(ChunkType::Data, 0ms, 61s);
    ASSERT_EQ(p.chunks.size(), 1u);
    EXPECT_EQ(be32(p.chunk().value), s.cumAck(2));
    EXPECT_GE(p.at - at, last);  // backing off, not a busy loop
    last = p.at - at;
    at = p.at;
    s.inject(sack(s.cumAck(1), 0));
  }
  EXPECT_FALSE(s.aborted);
  EXPECT_EQ(s.assoc().state(), State::Established);
  s.inject(sack(s.cumAck(2), 100000));
  EXPECT_EQ(s.expect(ChunkType::Data).chunks.size(), 1u);  // the next two, one per packet
  s.expect(ChunkType::Data);
}

// Review Focus 5: send() refuses beyond maxSendBuffer; onBufferedAmountLow when it drains.
TEST(Sctp, BackpressureBoundsQueue) {
  Options o;
  o.maxSendBuffer = 64 * 1024;
  o.sendBufferLowWatermark = 16 * 1024;
  Pair p(2, {.delay = 25ms}, o);
  size_t accepted = 0;
  while (accepted < 1000 && p.a.assoc.send(0, Ppid::Binary, Bytes(1000, 1)) == Error::None) ++accepted;
  EXPECT_EQ(p.a.assoc.send(0, Ppid::Binary, Bytes(1000, 1)), Error::WouldBlock);
  EXPECT_EQ(accepted, 65u);
  EXPECT_LE(p.a.assoc.bufferedAmount(0), 64u * 1024);
  EXPECT_EQ(p.a.bufferedLow, 0);
  p.net.runFor(10s);
  EXPECT_EQ(p.a.bufferedLow, 1);
  EXPECT_EQ(p.b.messages.size(), accepted);
  EXPECT_EQ(p.a.assoc.send(0, Ppid::Binary, Bytes(1000, 1)), Error::None);
}

// §8.3: an idle association exchanges heartbeats and stays up.
TEST(Sctp, HeartbeatKeepsIdleAssociation) {
  Pair p(3, {.delay = 25ms});
  p.net.runFor(600s);
  EXPECT_GE(p.count(ChunkType::Heartbeat), 2 * 15u);  // both sides, every ~30 s + RTO
  EXPECT_EQ(p.count(ChunkType::HeartbeatAck), p.count(ChunkType::Heartbeat));
  EXPECT_FALSE(p.a.aborted);
  EXPECT_FALSE(p.b.aborted);
  EXPECT_EQ(p.a.assoc.state(), State::Established);
  EXPECT_LT(p.a.assoc.metrics().rto, us(1'000'000));  // heartbeats measured the RTT
}

// §8.1 / §8.3: the peer vanishes - with data in flight (T3) or idle (heartbeats).
TEST(Sctp, PeerUnreachableAbortsAfterMaxRetrans) {
  {
    Pair p(4, {.delay = 25ms});
    p.net.setLink(Side::A, {.delay = 25ms, .loss = 1.0});
    p.net.setLink(Side::B, {.delay = 25ms, .loss = 1.0});
    ASSERT_EQ(p.a.assoc.send(0, Ppid::Binary, Bytes(100, 1)), Error::None);
    p.net.runFor(3600s);
    ASSERT_TRUE(p.a.aborted);
    EXPECT_NE(p.a.aborted->find("retransmission"), std::string::npos);
  }
  {
    Pair p(5, {.delay = 25ms});
    p.net.setLink(Side::A, {.delay = 25ms, .loss = 1.0});
    p.net.setLink(Side::B, {.delay = 25ms, .loss = 1.0});
    p.net.runFor(3600s);
    ASSERT_TRUE(p.a.aborted);
    EXPECT_NE(p.a.aborted->find("heartbeat"), std::string::npos);
    EXPECT_TRUE(p.b.aborted);
  }
}

// Karn's rule (§6.3.1 C5): an acknowledged retransmission gives no RTT sample.
TEST(Sctp, NoRttSampleFromRetransmissions) {
  PacketScript s;
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(100, 1)), Error::None);
  s.expect(ChunkType::Data);
  s.expect(ChunkType::Data, 1s);  // T3: RTO backs off to 2 s
  s.advance(50ms);
  s.inject(sack(s.cumAck(1), 100000));
  EXPECT_FALSE(s.assoc().metrics().srtt.count());
  EXPECT_EQ(s.assoc().metrics().rto, us(2'000'000));
}

// §8.3: a HEARTBEAT ACK counts only if it echoes our own Heartbeat Info.
TEST(Sctp, ForgedHeartbeatAckIgnored) {
  PacketScript s;
  s.establishActive(1);
  const Sent hb = s.expect(ChunkType::Heartbeat, 31s, 600ms);  // HB.interval + RTO +- RTO/2
  Bytes forged = hb.chunk().value;
  for (size_t i = 4; i < 12; ++i) forged[i] = 0;  // send time 0: an absurd RTT if believed
  forged.back() ^= 1;                             // and not our nonce
  s.inject({{ChunkType::HeartbeatAck, 0, forged}});
  EXPECT_EQ(s.assoc().metrics().rto, us(1'000'000));
  s.advance(40ms);
  s.inject({{ChunkType::HeartbeatAck, 0, hb.chunk().value}});
  EXPECT_EQ(s.assoc().metrics().srtt, us(40'000));
  EXPECT_EQ(s.assoc().metrics().rto, us(400'000));  // 40 + 4 x 20 ms, below RTO.Min
}

// A lone message after idle: the peer delays its SACK by 200 ms. RTO must allow for that,
// or every such message is retransmitted for nothing and cwnd collapses to one MTU.
TEST(Sctp, LoneMessagesAreNotRetransmitted) {
  Pair p(6, {.delay = 25ms});
  for (int i = 0; i < 20; ++i) {
    ASSERT_EQ(p.a.assoc.send(0, Ppid::Binary, Bytes(100, 1)), Error::None);
    p.net.runFor(1s);
  }
  EXPECT_EQ(p.b.messages.size(), 20u);
  EXPECT_EQ(p.a.assoc.metrics().retransmissions, 0u);
  EXPECT_GT(p.a.assoc.metrics().cwnd, 1200u);
}
