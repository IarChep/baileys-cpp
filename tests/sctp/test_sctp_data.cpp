// SCTP data transfer (RFC 9260 §6, RFC 8260): delivery order, fragmentation,
// bundling, SACK timing, I-DATA, serial-number wrap-around, limits.
#include <gtest/gtest.h>

#include <algorithm>
#include <random>

#include "ours_endpoint.h"
#include "packet_script.h"
#include "sctp/reassembly.h"
#include "sctp/tsn_tracker.h"

using namespace wa;
using namespace wa::sctp;
using namespace wa::sctp::test;

namespace {

struct Pair {
  VirtualNet net;
  OursEndpoint a, b;
  Pair(uint64_t seed, VirtualNet::Link link, const Options& oa = {}, const Options& ob = {}) : net(seed), a(oa), b(ob) {
    net.attach(Side::A, a);
    net.attach(Side::B, b);
    net.setLink(Side::A, link);
    net.setLink(Side::B, link);
    a.assoc.connect(net.now());
    net.runFor(5s);
  }
  size_t dataChunksOfType(ChunkType t) const {
    size_t n = 0;
    for (const Trace& tr : net.trace())
      if (const auto p = PacketView::parse(tr.data, false))
        for (const ChunkView& c : p->chunks()) n += c.type == t;
    return n;
  }
};

Bytes payload(size_t n, uint32_t seed) {
  Bytes b(n);
  std::mt19937 rng(seed);
  for (auto& x : b) x = static_cast<uint8_t>(rng());
  return b;
}

// DATA as packetdrill writes it: TSN relative to the peer's initial TSN 1.
Chunk dataAt(uint32_t tsn, uint16_t ssn, size_t len = 100, uint8_t flags = kFlagBeginning | kFlagEnding,
             uint16_t sid = 0) {
  return data(tsn, sid, ssn, 0, Bytes(len, 'p'), flags);
}

}  // namespace

// ------------------------------------------------------------------ units

TEST(TsnTracker, CumAckGapsDuplicates) {
  TsnTracker t;
  t.reset(99);
  EXPECT_EQ(t.observe(100), TsnTracker::Seen::New);
  EXPECT_EQ(t.cumAck(), 100u);
  EXPECT_EQ(t.observe(102), TsnTracker::Seen::New);
  EXPECT_EQ(t.observe(103), TsnTracker::Seen::New);
  EXPECT_EQ(t.observe(105), TsnTracker::Seen::New);
  EXPECT_EQ(t.cumAck(), 100u);
  const auto g = t.gaps(10);
  ASSERT_EQ(g.size(), 2u);
  EXPECT_EQ(g[0].start, 2);
  EXPECT_EQ(g[0].end, 3);
  EXPECT_EQ(g[1].start, 5);
  EXPECT_EQ(g[1].end, 5);
  EXPECT_EQ(t.observe(103), TsnTracker::Seen::Duplicate);
  EXPECT_EQ(t.observe(50), TsnTracker::Seen::Duplicate);
  EXPECT_EQ(t.duplicates().size(), 2u);
  EXPECT_EQ(t.observe(101), TsnTracker::Seen::New);
  EXPECT_EQ(t.cumAck(), 103u);
  EXPECT_EQ(t.observe(100 + 70000), TsnTracker::Seen::TooFar);
  EXPECT_EQ(t.observe(104), TsnTracker::Seen::New);
  EXPECT_EQ(t.cumAck(), 105u);
  EXPECT_FALSE(t.hasGaps());
}

TEST(TsnTracker, WrapsAround) {
  TsnTracker t;
  t.reset(0xfffffffd);
  for (uint32_t tsn : {0xffffffffu, 1u, 0xfffffffeu, 0u}) EXPECT_EQ(t.observe(tsn), TsnTracker::Seen::New);
  EXPECT_EQ(t.cumAck(), 1u);
  EXPECT_EQ(t.observe(0xffffffffu), TsnTracker::Seen::Duplicate);
}

TEST(Reassembly, SsnWrapsAround) {
  Reassembly r(1 << 20);
  const Bytes one{1};
  uint64_t tsn = uint64_t{1} << 32;
  // 65536 + 10 ordered messages on one stream: the SSN wraps once; deliver 0xfffe..0x0002 reordered.
  for (uint32_t i = 0; i < 0xfffe; ++i) {
    ASSERT_EQ(r.add(DataChunkView{0, 0, static_cast<uint16_t>(i), 0, false, true, true, false, one}, ++tsn),
              Reassembly::Result::Ok);
    ASSERT_TRUE(r.hasReady());
    r.popReady();
  }
  for (uint16_t ssn : {uint16_t{0}, uint16_t{0xffff}, uint16_t{2}, uint16_t{0xfffe}, uint16_t{1}}) {
    const Bytes body{static_cast<uint8_t>(ssn)};
    ASSERT_EQ(r.add(DataChunkView{0, 0, ssn, 0, false, true, true, false, body}, ++tsn), Reassembly::Result::Ok);
  }
  std::vector<uint8_t> order;
  while (r.hasReady()) order.push_back(r.popReady().data[0]);
  EXPECT_EQ(order, (std::vector<uint8_t>{0xfe, 0xff, 0, 1, 2}));
  EXPECT_EQ(r.bytesHeld(), 0u);
}

TEST(Reassembly, OversizedMessageRefused) {
  Reassembly r(1000);
  const Bytes part(400, 1);
  uint64_t tsn = uint64_t{1} << 32;
  EXPECT_EQ(r.add(DataChunkView{0, 0, 0, 0, false, true, false, false, part}, ++tsn), Reassembly::Result::Ok);
  EXPECT_EQ(r.add(DataChunkView{0, 0, 0, 0, false, false, false, false, part}, ++tsn), Reassembly::Result::Ok);
  EXPECT_EQ(r.add(DataChunkView{0, 0, 0, 0, false, false, false, false, part}, ++tsn), Reassembly::Result::TooLarge);
}

// ------------------------------------------------------------------ association

TEST(Sctp, OrderedDeliveryUnderReorder) {
  Pair p(1, {.delay = 20ms, .jitter = 15ms, .reorder = 0.3});
  ASSERT_EQ(p.b.connected, 1);
  for (uint32_t i = 0; i < 300; ++i) {
    ASSERT_EQ(p.a.assoc.send(0, Ppid::Binary, payload(1 + i % 700, i)), Error::None);
    if (i % 10 == 0) p.net.runFor(5ms);
  }
  p.net.runFor(10s);
  ASSERT_EQ(p.b.messages.size(), 300u);
  for (uint32_t i = 0; i < 300; ++i) EXPECT_EQ(p.b.messages[i].data, payload(1 + i % 700, i)) << i;
}

TEST(Sctp, UnorderedDeliveryImmediate) {
  PacketScript s;
  s.establishPassive(1);
  // TSN 2 arrives before TSN 1: an unordered message is delivered at once anyway.
  s.inject(data(2, 0, 0, 51, {9}, kFlagBeginning | kFlagEnding | kFlagUnordered));
  ASSERT_EQ(s.messages.size(), 1u);
  EXPECT_EQ(s.messages[0].data, Bytes{9});
  EXPECT_EQ(s.messages[0].ppid, 51u);
  // An ordered one behind a missing TSN waits.
  s.inject(dataAt(3, 1));
  EXPECT_EQ(s.messages.size(), 1u);
  s.inject(dataAt(1, 0));
  EXPECT_EQ(s.messages.size(), 3u);
}

TEST(Sctp, FragmentedMessage256KiB) {
  Pair p(2, {.delay = 25ms});
  const Bytes big = payload(256 * 1024, 7);
  ASSERT_EQ(p.a.assoc.send(3, Ppid::Binary, big), Error::None);
  p.net.runFor(30s);
  ASSERT_EQ(p.b.messages.size(), 1u);
  EXPECT_EQ(p.b.messages[0].stream, 3);
  EXPECT_EQ(p.b.messages[0].ppid, static_cast<uint32_t>(Ppid::Binary));
  EXPECT_EQ(p.b.messages[0].data, big);
  EXPECT_GT(p.dataChunksOfType(ChunkType::IData) + p.dataChunksOfType(ChunkType::Data), 220u);
}

TEST(Sctp, MessageLargerThanTheLimitRefused) {
  Pair p(2, {.delay = 25ms});
  EXPECT_EQ(p.a.assoc.send(0, Ppid::Binary, Bytes(256 * 1024 + 1)), Error::MessageTooLarge);
  EXPECT_EQ(p.a.assoc.send(0, Ppid::Binary, Bytes{}), Error::InvalidArgument);
  EXPECT_EQ(p.a.assoc.send(65535, Ppid::Binary, Bytes{1}), Error::InvalidArgument);  // only 0..65534 exist
}

TEST(Sctp, BundlesSmallMessages) {
  PacketScript s;
  s.establishActive(1);
  for (int i = 0; i < 10; ++i) ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(50, 'b')), Error::None);
  const Sent p = s.expect(ChunkType::Data);
  EXPECT_EQ(p.chunks.size(), 10u);
}

// RFC 9260 §6.2: a SACK at least every second packet and within 200 ms.
TEST(Sctp, DelayedSackEverySecondPacketOr200ms) {
  PacketScript s;
  s.establishPassive(1);
  s.inject(dataAt(1, 0));
  s.expect(ChunkType::Sack);  // the first DATA is acknowledged at once
  s.inject(dataAt(2, 1));
  s.expectNothingFor(199ms);
  EXPECT_EQ(be32(s.expect(ChunkType::Sack, 1ms).chunk().value), 2u);
  s.inject(dataAt(3, 2));
  s.expectNothingFor(50ms);
  s.inject(dataAt(4, 3));
  EXPECT_EQ(be32(s.expect(ChunkType::Sack).chunk().value), 4u);  // second packet
  s.expectNothingFor(300ms);
}

TEST(Sctp, ImmediateSackOnGap) {
  PacketScript s;
  s.establishPassive(1);
  s.inject(dataAt(1, 0));
  s.expect(ChunkType::Sack);
  s.inject(dataAt(3, 2));
  const Sent sackPacket = s.expect(ChunkType::Sack);
  const auto sack = SackChunkView::parse(sackPacket.chunk().view());
  ASSERT_TRUE(sack);
  EXPECT_EQ(sack->cumTsnAck, 1u);
  ASSERT_EQ(sack->gaps.size(), 1u);
  EXPECT_EQ(sack->gaps[0].start, 2);
  EXPECT_EQ(sack->gaps[0].end, 2);
}

TEST(Sctp, DuplicateTsnReported) {
  PacketScript s;
  s.establishPassive(1);
  s.inject(dataAt(1, 0));
  s.expect(ChunkType::Sack);
  s.inject(dataAt(1, 0));
  const Sent sackPacket = s.expect(ChunkType::Sack);
  const auto sack = SackChunkView::parse(sackPacket.chunk().view());
  ASSERT_TRUE(sack);
  ASSERT_EQ(sack->duplicates.size(), 1u);
  EXPECT_EQ(sack->duplicates[0], 1u);
  EXPECT_EQ(s.messages.size(), 1u);
}

TEST(Sctp, IDataNegotiatedBothSides) {
  {  // ours <-> ours: both announce I-DATA, so only I-DATA is used.
    Pair p(3, {.delay = 25ms});
    ASSERT_EQ(p.a.assoc.send(1, Ppid::Binary, payload(256 * 1024, 1)), Error::None);
    ASSERT_EQ(p.a.assoc.send(2, Ppid::String, Bytes(100, 's')), Error::None);
    p.net.runFor(30s);
    ASSERT_EQ(p.b.messages.size(), 2u);
    // Interleaving: the small message on stream 2 is not stuck behind the 256 KiB one.
    EXPECT_EQ(p.b.messages[0].stream, 2);
    EXPECT_EQ(p.dataChunksOfType(ChunkType::Data), 0u);
    EXPECT_GT(p.dataChunksOfType(ChunkType::IData), 0u);
  }
  {  // a peer without I-DATA gets DATA.
    PacketScript s;
    s.inject(init(1, 10, 10, 1));
    s.expect(ChunkType::InitAck);
    s.echoCookie();
    s.expect(ChunkType::CookieAck);
    ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(10, 1)), Error::None);
    s.expect(ChunkType::Data);
  }
}

// I-DATA from a peer that did not negotiate it (or DATA when it did) is a protocol violation.
TEST(Sctp, WrongDataChunkKindAborts) {
  PacketScript s;
  s.establishPassive(1);
  Chunk idata{ChunkType::IData, kFlagBeginning | kFlagEnding, {0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7}};
  s.inject(idata);
  EXPECT_EQ(s.expect(ChunkType::Abort).chunk().type, ChunkType::Abort);
  EXPECT_TRUE(s.aborted);
}

// Review Focus 2: TSN wrap-around under loss, everything delivered once, in order.
TEST(Sctp, TsnWrapAroundUnderLoss) {
  Options o;
  o.initialTsn = 0xfffffff0;
  Pair p(4, {.delay = 20ms, .loss = 0.05}, o, o);
  ASSERT_EQ(p.b.connected, 1);
  for (uint32_t i = 0; i < 10000; ++i) {
    ASSERT_EQ(p.a.assoc.send(static_cast<uint16_t>(i % 4), Ppid::Binary, payload(1 + i % 300, i)), Error::None);
    if (i % 50 == 49) p.net.runFor(20ms);
  }
  p.net.runFor(120s);
  ASSERT_EQ(p.b.messages.size(), 10000u);
  std::vector<uint32_t> next(4, 0);
  for (const auto& m : p.b.messages) {
    const uint32_t i = next[m.stream] * 4 + m.stream;
    ASSERT_EQ(m.data, payload(1 + i % 300, i)) << "stream " << m.stream << " message " << next[m.stream];
    ++next[m.stream];
  }
}

// Review Focus 4: fragments of a message that never ends: ABORT once it passes the limit.
TEST(Sctp, ReassemblyLimitAborts) {
  Options o;
  o.maxMessageSize = 4096;
  PacketScript s(o);
  s.establishPassive(1);
  s.inject(dataAt(1, 0, 1000, kFlagBeginning));
  for (uint32_t tsn = 2; tsn <= 4; ++tsn) s.inject(dataAt(tsn, 0, 1000, 0));
  EXPECT_FALSE(s.aborted);
  s.discardSent();  // the SACKs
  s.inject(dataAt(5, 0, 1000, 0));
  const Sent a = s.expect(ChunkType::Abort);
  EXPECT_EQ(tlvsOf(a.chunk().value).at(0).first, static_cast<uint16_t>(Cause::ProtocolViolation));
  EXPECT_TRUE(s.aborted);
}

// Shutdown waits for queued and outstanding data (RFC 9260 §9.2).
TEST(Sctp, ShutdownDeliversPendingDataFirst) {
  Pair p(5, {.delay = 25ms, .loss = 0.1});
  for (int i = 0; i < 50; ++i) ASSERT_EQ(p.a.assoc.send(0, Ppid::Binary, payload(3000, i)), Error::None);
  p.a.assoc.shutdown(p.net.now());
  EXPECT_EQ(p.a.assoc.send(0, Ppid::Binary, Bytes{1}), Error::NotEstablished);
  p.net.runFor(60s);
  EXPECT_EQ(p.b.messages.size(), 50u);
  EXPECT_TRUE(p.a.closed);
  EXPECT_TRUE(p.b.closed);
}

// RFC 9260 §7.2.4: the third miss indication retransmits at once, long before T3 (1 s here).
TEST(Sctp, FastRetransmitOnThirdMissIndication) {
  PacketScript s;
  s.establishActive(1);
  for (int i = 0; i < 5; ++i) {
    ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(1000, static_cast<uint8_t>(i))), Error::None);
    EXPECT_EQ(be32(s.expect(ChunkType::Data).chunk().value), s.cumAck(static_cast<uint32_t>(i) + 1));
    s.inject(sack(s.cumAck(1), 100000));  // TSN 1 acked; then 3, 4, 5 arrive without 2
  }
  s.discardSent();
  for (uint16_t end = 2; end <= 4; ++end) {
    s.inject(sack(s.cumAck(1), 100000, {{2, end}}));
    if (end < 4) s.expectNothingFor(1ms);
  }
  const Sent r = s.expect(ChunkType::Data);
  EXPECT_EQ(be32(r.chunk().value), s.cumAck(2));
  EXPECT_EQ(s.assoc().metrics().retransmissions, 1u);
  EXPECT_TRUE(s.assoc().metrics().cwnd >= 4u * 1200u);  // §7.2.4: ssthresh = max(cwnd/2, 4 MTU)
}

// §6.3.2 R3: an acknowledgement that advances the cumulative TSN restarts T3 for what is left.
TEST(Sctp, T3RestartsWhenCumAckAdvances) {
  Options o;
  o.rtoMin = o.rtoMax = o.rtoInitial;  // RTO pinned at 1 s whatever the RTT
  PacketScript s(o);
  s.establishActive(1);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(100, 1)), Error::None);
  s.expect(ChunkType::Data);
  s.advance(900ms);
  ASSERT_EQ(s.assoc().send(0, Ppid::Binary, Bytes(100, 2)), Error::None);
  s.expect(ChunkType::Data);
  s.inject(sack(s.cumAck(1), 100000));
  s.expectNothingFor(999ms);  // not at 1 s: T3 restarted at 0.9 s
  EXPECT_EQ(be32(s.expect(ChunkType::Data, 1ms).chunk().value), s.cumAck(2));
}

// Security review: data that can never be delivered must not grow memory without
// bound, whatever TSN it carries. Each case keeps every chunk at cum ack + 1.
TEST(Sctp, UndeliverableDataStaysWithinTheReceiveWindow) {
  Options o;
  o.aRwnd = 64 * 1024;
  const auto flood = [&](auto chunkFor) {
    PacketScript s(o);
    s.establishPassive(1);
    uint32_t lastCum = 0;
    for (uint32_t tsn = 1; tsn <= 20000; ++tsn) {
      s.inject(chunkFor(tsn));
      s.discardSent();
    }
    s.advance(1s);
    s.inject(chunkFor(20001));
    const Sent ack = s.expect(ChunkType::Sack, 0ms, 1s);
    lastCum = be32(ack.chunk().value);
    return lastCum;
  };
  // Middle fragments of a message whose first fragment never comes.
  EXPECT_LT(flood([](uint32_t tsn) { return data(tsn, 0, 0, 0, Bytes(1000, 'm'), 0); }), 200u);
  // The same with 1-byte fragments: container overhead counts too.
  EXPECT_LT(flood([](uint32_t tsn) { return data(tsn, 0, 0, 0, Bytes(1, 'm'), 0); }), 2000u);
  // Complete ordered messages that wait forever for SSN 0.
  EXPECT_LT(flood([](uint32_t tsn) { return data(tsn, 0, static_cast<uint16_t>(tsn), 0, Bytes(1000, 'w')); }), 200u);
}
