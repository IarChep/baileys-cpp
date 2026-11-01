// SCTP extensions: partial reliability (RFC 3758, RFC 7496), stream
// reconfiguration (RFC 6525) and stream schedulers (RFC 8260 §3).
#include <gtest/gtest.h>

#include <algorithm>
#include <set>

#include "ours_endpoint.h"
#include "packet_script.h"

using namespace wa;
using namespace wa::sctp;
using namespace wa::sctp::test;

namespace {

struct Pair {
  VirtualNet net;
  OursEndpoint a, b;
  Pair(uint64_t seed, VirtualNet::Link link, const Options& o = {}) : net(seed), a(o), b(o) {
    net.attach(Side::A, a);
    net.attach(Side::B, b);
    net.setLink(Side::A, {.delay = link.delay});
    net.setLink(Side::B, {.delay = link.delay});
    a.assoc.connect(net.now());
    net.runFor(2s);
    net.setLink(Side::A, link);
    net.setLink(Side::B, link);
  }
  size_t count(ChunkType t) const {
    size_t n = 0;
    for (const Trace& tr : net.trace())
      if (const auto p = PacketView::parse(tr.data, false))
        for (const ChunkView& c : p->chunks()) n += c.type == t;
    return n;
  }
  // DATA / I-DATA TSNs on `stream` that went on the wire more than once.
  size_t retransmittedTsns(uint16_t stream) const {
    std::multiset<uint32_t> seen;
    for (const Trace& tr : net.trace())
      if (tr.from == Side::A)
        if (const auto p = PacketView::parse(tr.data, false))
          for (const ChunkView& c : p->chunks()) {
            if (c.type == ChunkType::Data)
              if (const auto d = DataChunkView::parse(c); d && d->stream == stream) seen.insert(d->tsn);
            if (c.type == ChunkType::IData)
              if (const auto d = IDataChunkView::parse(c); d && d->stream == stream) seen.insert(d->tsn);
          }
    size_t n = 0;
    for (auto it = seen.begin(); it != seen.end(); it = seen.upper_bound(*it)) n += seen.count(*it) > 1;
    return n;
  }
};

Bytes numbered(uint32_t i, size_t size = 200) {
  Bytes b(size, 0x77);
  for (int k = 0; k < 4; ++k) b[static_cast<size_t>(k)] = static_cast<uint8_t>(i >> (24 - 8 * k));
  return b;
}
uint32_t numberOf(const Bytes& b) { return be32(b); }

Bytes param16(uint16_t type, std::initializer_list<uint32_t> words, std::initializer_list<uint16_t> streams = {}) {
  Bytes v;
  for (uint32_t w : words) v.insert(v.end(), {uint8_t(w >> 24), uint8_t(w >> 16), uint8_t(w >> 8), uint8_t(w)});
  for (uint16_t s : streams) v.insert(v.end(), {uint8_t(s >> 8), uint8_t(s)});
  return tlv(type, v);
}
Chunk reconfig(const Bytes& param) { return {ChunkType::ReConfig, 0, param}; }
// The result of the Re-configuration Response in a RE-CONFIG we sent.
std::pair<uint32_t, uint32_t> responseOf(const Chunk& c) {
  const auto params = tlvsOf(c.value);
  for (const auto& [type, v] : params)
    if (type == kParamReconfigResponse) return {be32(v), be32(std::span(v).subspan(4))};
  ADD_FAILURE() << "no Re-configuration Response";
  return {0, 0};
}

}  // namespace

// ------------------------------------------------------------------ PR-SCTP

// Unordered, no retransmission, 20 % loss: nothing is sent twice, FORWARD-TSN moves the
// peer's ack point over the holes, and a reliable message at the end still arrives.
TEST(PrSctp, MaxRetransmitsZeroIsUdpLike) {
  Pair p(1, {.delay = 20ms, .loss = 0.2});
  ASSERT_EQ(p.b.connected, 1);
  for (uint32_t i = 0; i < 500; ++i) {
    ASSERT_EQ(p.a.assoc.send(1, Ppid::Binary, numbered(i), {.unordered = true, .maxRetransmits = 0}), Error::None);
    if (i % 10 == 9) p.net.runFor(20ms);
  }
  p.net.runFor(5s);
  p.net.setLink(Side::A, {.delay = 20ms});
  p.net.setLink(Side::B, {.delay = 20ms});
  ASSERT_EQ(p.a.assoc.send(2, Ppid::Binary, numbered(9999)), Error::None);
  p.net.runFor(10s);
  EXPECT_EQ(p.retransmittedTsns(1), 0u);           // (the reliable one may see a spurious T3: delayed SACK vs RTO.Min)
  EXPECT_GT(p.count(ChunkType::IForwardTsn), 0u);  // ours <-> ours: I-DATA, so I-FORWARD-TSN
  std::set<uint32_t> got;
  bool reliableArrived = false;
  for (const auto& m : p.b.messages) {
    if (m.stream == 2) reliableArrived = numberOf(m.data) == 9999;
    else EXPECT_TRUE(got.insert(numberOf(m.data)).second) << "duplicate " << numberOf(m.data);
  }
  EXPECT_TRUE(reliableArrived);
  EXPECT_GT(got.size(), 300u);  // ~80 % of 500
  EXPECT_LT(got.size(), 500u);
  EXPECT_EQ(p.a.assoc.metrics().flightSize, 0u);
}

// Ordered with a retransmission limit: the receiver skips the abandoned SSNs and keeps
// delivering in order instead of waiting forever.
TEST(PrSctp, OrderedAbandonedMessagesAreSkipped) {
  Pair p(2, {.delay = 20ms, .loss = 0.2});
  for (uint32_t i = 0; i < 300; ++i) {
    ASSERT_EQ(p.a.assoc.send(0, Ppid::Binary, numbered(i), {.maxRetransmits = 1}), Error::None);
    if (i % 10 == 9) p.net.runFor(20ms);
  }
  p.net.runFor(5s);
  p.net.setLink(Side::A, {.delay = 20ms});
  p.net.setLink(Side::B, {.delay = 20ms});
  ASSERT_EQ(p.a.assoc.send(0, Ppid::Binary, numbered(9999)), Error::None);
  p.net.runFor(10s);
  ASSERT_FALSE(p.b.messages.empty());
  EXPECT_EQ(numberOf(p.b.messages.back().data), 9999u);
  for (size_t i = 1; i + 1 < p.b.messages.size(); ++i)
    EXPECT_LT(numberOf(p.b.messages[i - 1].data), numberOf(p.b.messages[i].data));
}

// A message whose lifetime ends while it waits in the queue is never sent.
TEST(PrSctp, LifetimeExpiresQueued) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 1, {stateCookie4(), tlv(kParamForwardTsnSupported, {})}, 1500));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1100, 1)), Error::None);
  s.expect(ChunkType::Data);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, 2), {.lifetime = 100ms}), Error::None);  // 400 B window left
  s.advance(200ms);
  s.inject(sack(s.cumAck(1), 100000));
  s.expectNothingFor(10ms);
  EXPECT_EQ(s.assoc().bufferedAmount(0), 0u);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(500, 3)), Error::None);
  const Sent d = s.expect(ChunkType::Data);
  const auto v = DataChunkView::parse(d.chunk().view());
  EXPECT_EQ(v->payload.size(), 500u);
  EXPECT_EQ(v->ssn, 1);  // the expired message never took an SSN
}

// A fragmented message whose lifetime ends after its first fragment went out (and was
// acknowledged): its rest is never sent, and a FORWARD-TSN over a placeholder TSN tells the
// receiver to skip its SSN - otherwise the stream's next message would wait for it forever.
TEST(PrSctp, PartlySentMessageExpires) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 1, 1, 1, {stateCookie4(), tlv(kParamForwardTsnSupported, {})}, 1500));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(3000, 1), {.lifetime = 100ms}), Error::None);
  EXPECT_EQ(s.expect(ChunkType::Data).chunk().flags, kFlagBeginning);  // the rest waits for the window
  s.advance(200ms);
  s.inject(sack(s.cumAck(1), 100000));
  const Sent f = s.expect(ChunkType::ForwardTsn);
  EXPECT_EQ(f.chunk().value, (Bytes{static_cast<uint8_t>(s.cumAck(2) >> 24), static_cast<uint8_t>(s.cumAck(2) >> 16),
                                    static_cast<uint8_t>(s.cumAck(2) >> 8), static_cast<uint8_t>(s.cumAck(2)), 0, 0, 0,
                                    0}));  // new cum TSN = the placeholder; stream 0, SSN 0
  s.expectNothingFor(10ms);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(100, 2)), Error::None);
  const Sent d = s.expect(ChunkType::Data);
  const auto v = DataChunkView::parse(d.chunk().view());
  EXPECT_EQ(v->tsn, s.cumAck(3));
  EXPECT_EQ(v->ssn, 1);
}

// The receiving side of FORWARD-TSN (RFC 3758 §3.6): skip the TSNs and the stream's SSNs.
TEST(PrSctp, ForwardTsnReceived) {
  PacketScript s;
  s.inject(init(1, 1, 1, 1, {tlv(kParamForwardTsnSupported, {})}));
  s.expect(ChunkType::InitAck);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  s.inject(data(1, 0, 0, 0, Bytes(10, 'a')));
  s.inject(data(3, 0, 2, 0, Bytes(10, 'c')));  // TSN 2 / SSN 1 abandoned by the peer
  s.discardSent();
  EXPECT_EQ(s.messages.size(), 1u);
  s.inject({ChunkType::ForwardTsn, 0, {0, 0, 0, 2, 0, 0, 0, 1}});  // new cum TSN 2, stream 0 SSN 1
  EXPECT_EQ(s.messages.size(), 2u);
  const Sent ack = s.expect(ChunkType::Sack);
  EXPECT_EQ(be32(ack.chunk().value), 3u);
}

TEST(PrSctp, IForwardTsnWithIData) {
  Pair p(3, {.delay = 20ms, .loss = 0.2});
  for (uint32_t i = 0; i < 300; ++i) {
    ASSERT_EQ(p.a.assoc.send(static_cast<uint16_t>(i % 2), Ppid::Binary, numbered(i, 3000),
                             {.unordered = i % 4 == 0, .maxRetransmits = 0}),
              Error::None);
    if (i % 10 == 9) p.net.runFor(20ms);
  }
  p.net.runFor(5s);
  p.net.setLink(Side::A, {.delay = 20ms});
  p.net.setLink(Side::B, {.delay = 20ms});
  ASSERT_EQ(p.a.assoc.send(1, Ppid::Binary, numbered(9999)), Error::None);
  p.net.runFor(10s);
  EXPECT_GT(p.count(ChunkType::IForwardTsn), 0u);
  EXPECT_EQ(p.count(ChunkType::ForwardTsn), 0u);
  EXPECT_EQ(p.count(ChunkType::Data), 0u);
  ASSERT_FALSE(p.b.messages.empty());
  EXPECT_EQ(numberOf(p.b.messages.back().data), 9999u);
}

// ------------------------------------------------------------------ stream reconfiguration

TEST(Reconfig, ResetOutgoingStreamResetsSsn) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 4, 4, 1, {stateCookie4(), tlv(kParamSupportedExtensions, {0x82})}));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(10, 1)), Error::None);
  s.expect(ChunkType::Data);
  s.inject(sack(s.cumAck(1), 100000));
  const uint16_t streams[] = {0};
  ASSERT_EQ(s.assoc().resetStreams(streams), Error::None);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(10, 2)), Error::None);  // waits for the reset
  const Sent r = s.expect(ChunkType::ReConfig);
  ASSERT_EQ(r.chunks.size(), 1u);
  s.expectNothingFor(10ms);
  const auto params = tlvsOf(r.chunk().value);
  ASSERT_EQ(params.size(), 1u);
  EXPECT_EQ(params[0].first, kParamOutgoingSsnReset);
  const uint32_t requestSeq = be32(params[0].second);
  EXPECT_EQ(be32(std::span(params[0].second).subspan(8)), s.cumAck(1));  // sender's last assigned TSN
  EXPECT_EQ(Bytes(params[0].second.begin() + 12, params[0].second.end()), (Bytes{0, 0}));
  s.inject(reconfig(param16(kParamReconfigResponse, {requestSeq, 1})));  // Success - Performed
  const Sent d = s.expect(ChunkType::Data);
  const auto v = DataChunkView::parse(d.chunk().view());
  ASSERT_TRUE(v);
  EXPECT_EQ(v->ssn, 0);  // SSN back to 0
}

// fuzz_sctp_pair: a second reset of a stream while the first is in flight. The first
// response must not unpause the stream: data would leave with a reset SSN before the peer
// performs the second reset, and be dropped there as already delivered.
TEST(Reconfig, SecondResetKeepsTheStreamPaused) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 4, 4, 1, {stateCookie4(), tlv(kParamSupportedExtensions, {0x82})}, 100000));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  const uint16_t streams[] = {0};
  ASSERT_EQ(s.assoc().resetStreams(streams), Error::None);
  const Sent first = s.expect(ChunkType::ReConfig);
  ASSERT_EQ(s.assoc().resetStreams(streams), Error::None);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(10, 1)), Error::None);
  s.expectNothingFor(10ms);
  s.inject(reconfig(param16(kParamReconfigResponse, {be32(tlvsOf(first.chunk().value).at(0).second), 1})));
  const Sent second = s.expect(ChunkType::ReConfig);
  s.expectNothingFor(10ms);  // still paused
  s.inject(reconfig(param16(kParamReconfigResponse, {be32(tlvsOf(second.chunk().value).at(0).second), 1})));
  const Sent d = s.expect(ChunkType::Data);
  const auto v = DataChunkView::parse(d.chunk().view());
  ASSERT_TRUE(v);
  EXPECT_EQ(v->ssn, 0);
}

// fuzz_sctp_pair: the request waits until nothing of the stream is in flight. A FORWARD-TSN
// sent before the peer acknowledges would otherwise repeat the stream's old SSN / MID after the
// peer has reset it, and the peer would skip the new message that reuses the number.
TEST(Reconfig, RequestWaitsForTheStreamsDataInFlight) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 4, 4, 1, {stateCookie4(), tlv(kParamSupportedExtensions, {0x82})}, 100000));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(10, 1)), Error::None);
  s.expect(ChunkType::Data);
  const uint16_t streams[] = {0};
  ASSERT_EQ(s.assoc().resetStreams(streams), Error::None);
  s.expectNothingFor(10ms);  // not while TSN 1 is unacknowledged
  s.inject(sack(s.cumAck(1), 100000));
  s.expect(ChunkType::ReConfig);
}

// What was sent before resetStreams() goes first, with its old SSN; what comes after waits.
TEST(Reconfig, DataQueuedBeforeTheResetGoesFirst) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 4, 4, 1, {stateCookie4(), tlv(kParamSupportedExtensions, {0x82})}, 100000));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(10, 1)), Error::None);
  const uint16_t streams[] = {0};
  ASSERT_EQ(s.assoc().resetStreams(streams), Error::None);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(20, 2)), Error::None);
  const Sent first = s.expect(ChunkType::Data);
  EXPECT_EQ(DataChunkView::parse(first.chunk().view())->payload.size(), 10u);
  s.expectNothingFor(10ms);
  s.inject(sack(s.cumAck(1), 100000));
  const Sent r = s.expect(ChunkType::ReConfig);
  s.inject(reconfig(param16(kParamReconfigResponse, {be32(tlvsOf(r.chunk().value).at(0).second), 1})));
  const Sent second = s.expect(ChunkType::Data);
  const auto v = DataChunkView::parse(second.chunk().view());
  EXPECT_EQ(v->payload.size(), 20u);
  EXPECT_EQ(v->ssn, 0);
}

TEST(Reconfig, PeerInitiatedResetDelivered) {
  PacketScript s;
  s.inject(init(1, 4, 4, 1, {tlv(kParamSupportedExtensions, {0x82})}));
  s.expect(ChunkType::InitAck);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  s.inject(data(1, 1, 0, 0, Bytes(10, 'a')));
  s.inject(data(2, 1, 1, 0, Bytes(10, 'b')));
  s.discardSent();
  s.inject(reconfig(param16(kParamOutgoingSsnReset, {1, 0, 2}, {1})));  // request 1, last TSN 2, stream 1
  const Sent r = s.expect(ChunkType::ReConfig);
  EXPECT_EQ(responseOf(r.chunk()), (std::pair<uint32_t, uint32_t>{1, 1}));
  ASSERT_EQ(s.resets.size(), 1u);
  EXPECT_EQ(s.resets[0], std::vector<uint16_t>{1});
  s.inject(data(3, 1, 0, 0, Bytes(10, 'c')));  // SSN 0 again
  EXPECT_EQ(s.messages.size(), 3u);
}

TEST(Reconfig, InProgressReturnsInProgress) {
  PacketScript s;
  s.inject(init(1, 4, 4, 1, {tlv(kParamSupportedExtensions, {0x82})}));
  s.expect(ChunkType::InitAck);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  s.inject(data(1, 0, 0, 0, Bytes(10, 'a')));
  s.discardSent();
  s.inject(reconfig(param16(kParamOutgoingSsnReset, {1, 0, 3}, {0})));  // TSNs 2, 3 not here yet
  EXPECT_EQ(responseOf(s.expect(ChunkType::ReConfig).chunk()), (std::pair<uint32_t, uint32_t>{1, 6}));
  EXPECT_TRUE(s.resets.empty());
  s.inject(data(2, 0, 1, 0, Bytes(10, 'b')));
  s.inject(data(3, 0, 2, 0, Bytes(10, 'c')));
  s.discardSent();
  s.inject(reconfig(param16(kParamOutgoingSsnReset, {1, 0, 3}, {0})));  // the sender retries
  EXPECT_EQ(responseOf(s.expect(ChunkType::ReConfig).chunk()), (std::pair<uint32_t, uint32_t>{1, 1}));
  EXPECT_EQ(s.resets.size(), 1u);
  s.inject(reconfig(param16(kParamOutgoingSsnReset, {7, 0, 3}, {0})));  // out of sequence
  EXPECT_EQ(responseOf(s.expect(ChunkType::ReConfig).chunk()), (std::pair<uint32_t, uint32_t>{7, 5}));
}

TEST(Reconfig, BothSidesOfOurOwn) {
  Pair p(4, {.delay = 20ms});
  for (int i = 0; i < 3; ++i) ASSERT_EQ(p.a.assoc.send(5, Ppid::Binary, numbered(i)), Error::None);
  const uint16_t streams[] = {5};
  ASSERT_EQ(p.a.assoc.resetStreams(streams), Error::None);
  ASSERT_EQ(p.a.assoc.send(5, Ppid::Binary, numbered(3)), Error::None);  // queued behind the reset
  p.net.runFor(2s);
  ASSERT_EQ(p.b.resets.size(), 1u);
  EXPECT_EQ(p.b.resets[0], std::vector<uint16_t>{5});
  ASSERT_EQ(p.b.messages.size(), 4u);
  for (uint32_t i = 0; i < 4; ++i) EXPECT_EQ(numberOf(p.b.messages[i].data), i);
}

// ------------------------------------------------------------------ schedulers

// RFC 8260 §3.6 / RFC 8831 priorities: 256 vs 512 share the link 1:2.
TEST(Sched, WfqSharesBandwidthByPriority) {
  Options o;
  o.scheduler = Scheduler::WeightedFairQueue;
  o.maxSendBuffer = 64 * 1024 * 1024;
  Pair p(5, {.delay = 20ms}, o);
  p.a.assoc.setStreamPriority(1, 256);
  p.a.assoc.setStreamPriority(2, 512);
  for (int i = 0; i < 5000; ++i) {
    ASSERT_EQ(p.a.assoc.send(1, Ppid::Binary, Bytes(1000, 1)), Error::None);
    ASSERT_EQ(p.a.assoc.send(2, Ppid::Binary, Bytes(1000, 2)), Error::None);
  }
  p.net.runFor(60s);
  ASSERT_EQ(p.b.messages.size(), 10000u);
  // The share while both streams had data: messages delivered before the last high-priority one.
  size_t low = 0, high = 0;
  for (const auto& m : p.b.messages) {
    (m.stream == 1 ? low : high) += 1;
    if (high == 5000) break;
  }
  const double ratio = static_cast<double>(high) / static_cast<double>(low);
  EXPECT_NEAR(ratio, 2.0, 0.1) << high << " / " << low;
}

TEST(Sched, RoundRobinAlternatesStreams) {
  PacketScript s;
  s.connect();
  s.expect(ChunkType::Init);
  s.inject(initAck(2, 4, 4, 1, {stateCookie4()}, 1'000'000));
  s.expect(ChunkType::CookieEcho);
  s.inject(cookieAck());
  for (int i = 0; i < 3; ++i) ASSERT_EQ(s.assoc().send(1, Ppid::Binary, Bytes(1100, 1)), Error::None);
  for (int i = 0; i < 3; ++i) ASSERT_EQ(s.assoc().send(2, Ppid::Binary, Bytes(1100, 2)), Error::None);
  std::vector<uint16_t> order;
  for (int i = 0; i < 4; ++i) order.push_back(DataChunkView::parse(s.expect(ChunkType::Data).chunk().view())->stream);
  EXPECT_EQ(order, (std::vector<uint16_t>{1, 2, 1, 2}));
}
