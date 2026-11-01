// The usrsctp oracle on the virtual network: two usrsctp endpoints must
// associate before any of our SCTP code is trusted against them.
#include <gtest/gtest.h>

#include <set>

#include "reference/usrsctp_peer.h"
#include "vnet.h"

using namespace wa::sctp::test;

TEST(Usrsctp, TwoReferenceEndpointsHandshake) {
  VirtualNet net(11);
  UsrsctpEndpoint client(UsrsctpEndpoint::Role::Client, net.now());
  UsrsctpEndpoint server(UsrsctpEndpoint::Role::Server, net.now());
  net.attach(Side::A, client);
  net.attach(Side::B, server);
  net.setLink(Side::A, {.delay = std::chrono::milliseconds(25)});
  net.setLink(Side::B, {.delay = std::chrono::milliseconds(25)});
  client.connect();
  net.runFor(std::chrono::seconds(2));
  ASSERT_TRUE(client.established());
  ASSERT_TRUE(server.established());
  ASSERT_TRUE(client.send(0, 53, {1, 2, 3}));
  net.runFor(std::chrono::milliseconds(500));
  ASSERT_EQ(server.messages().size(), 1u);
  EXPECT_EQ(server.messages()[0].data, (wa::Bytes{1, 2, 3}));
  EXPECT_EQ(server.messages()[0].ppid, 53u);
}

#include <cstdlib>
#include <filesystem>
#include <fstream>

#include "sctp/wire.h"

// Every packet usrsctp puts on the wire parses (CRC included) and rebuilds
// byte for byte from the views. With SCTP_WRITE_CORPUS=<dir>, the packets are
// written there as fuzz seeds (tests/fuzz/corpus/sctp_packet).
TEST(Usrsctp, WirePacketsRoundTripThroughOurViews) {
  using namespace wa::sctp;
  VirtualNet net(13);
  UsrsctpEndpoint client(UsrsctpEndpoint::Role::Client, net.now());
  UsrsctpEndpoint server(UsrsctpEndpoint::Role::Server, net.now());
  net.attach(Side::A, client);
  net.attach(Side::B, server);
  net.setLink(Side::A, {.delay = std::chrono::milliseconds(20), .loss = 0.1});
  net.setLink(Side::B, {.delay = std::chrono::milliseconds(20), .loss = 0.1});
  client.connect();
  net.runFor(std::chrono::seconds(3));
  ASSERT_TRUE(client.established() && server.established());
  for (int i = 0; i < 20; ++i) {
    ASSERT_TRUE(client.send(static_cast<uint16_t>(i % 3), 53, wa::Bytes(static_cast<size_t>(1 + 300 * i), 'c'), i % 2));
    ASSERT_TRUE(server.send(0, 51, wa::Bytes(40, 's')));
    net.runFor(std::chrono::milliseconds(100));
  }
  net.runFor(std::chrono::seconds(5));
  const char* corpus = std::getenv("SCTP_WRITE_CORPUS");
  std::set<int> kinds;
  int n = 0;
  for (const Trace& t : net.trace()) {
    const auto p = PacketView::parse(t.data, true);
    ASSERT_TRUE(p) << "packet " << n << " of " << t.data.size() << " bytes";
    PacketBuilder again(p->header().srcPort, p->header().dstPort, p->header().vtag);
    for (const ChunkView& c : p->chunks()) {
      kinds.insert(static_cast<int>(c.type));
      ASSERT_TRUE(again.addRaw(c.type, c.flags, c.value));
    }
    ASSERT_EQ(again.finish(), t.data) << "packet " << n;
    if (corpus) {
      std::ofstream out(std::filesystem::path(corpus) / ("usrsctp-" + std::to_string(n)), std::ios::binary);
      out.write(reinterpret_cast<const char*>(t.data.data()), static_cast<std::streamsize>(t.data.size()));
    }
    ++n;
  }
  // The run exercised setup, data, SACK and (under loss) retransmissions.
  for (ChunkType k : {ChunkType::Init, ChunkType::InitAck, ChunkType::CookieEcho, ChunkType::CookieAck, ChunkType::Data,
                      ChunkType::Sack})
    EXPECT_TRUE(kinds.contains(static_cast<int>(k))) << "chunk type " << static_cast<int>(k);
}

// ------------------------------------------------------------------ our stack against usrsctp

#include "ours_endpoint.h"

namespace {

// usrsctp and our Association, `ours` connecting or accepting; the first 3 s
// lose packets at `loss`, so INIT / COOKIE ECHO retransmissions are exercised.
void handshake(bool oursConnects, uint64_t seed, double loss) {
  using namespace wa::sctp;
  using namespace std::chrono_literals;
  VirtualNet net(seed);
  OursEndpoint ours;
  UsrsctpEndpoint peer(oursConnects ? UsrsctpEndpoint::Role::Server : UsrsctpEndpoint::Role::Client, net.now());
  net.attach(Side::A, ours);
  net.attach(Side::B, peer);
  for (Side s : {Side::A, Side::B}) net.setLink(s, {.delay = 25ms, .loss = loss});
  if (oursConnects) ours.assoc.connect(net.now());
  else peer.connect();
  net.runFor(3s);
  for (Side s : {Side::A, Side::B}) net.setLink(s, {.delay = 25ms});
  net.runFor(60s);
  ASSERT_EQ(ours.connected, 1) << "seed " << seed;
  ASSERT_TRUE(peer.established()) << "seed " << seed;
  ours.assoc.shutdown(net.now());
  net.runFor(2s);
  EXPECT_TRUE(ours.closed) << "seed " << seed;
  EXPECT_FALSE(ours.aborted) << "seed " << seed;
}

}  // namespace

TEST(Sctp, HandshakeOursToUsrsctp) {
  handshake(true, 1, 0);
  for (uint64_t seed = 2; seed < 12; ++seed) handshake(true, seed, 0.3);
}

TEST(Sctp, HandshakeUsrsctpToOurs) {
  handshake(false, 1, 0);
  for (uint64_t seed = 2; seed < 12; ++seed) handshake(false, seed, 0.3);
}

// ------------------------------------------------------------------ differential: data delivery

#include <algorithm>
#include <cstdio>
#include <map>
#include <random>

namespace {

struct Sent {
  uint16_t stream;
  uint32_t ppid;
  bool unordered;
  wa::Bytes data;
};

std::vector<Sent> workload(uint64_t seed) {
  std::mt19937_64 rng(seed);
  std::vector<Sent> w;
  for (int i = 0; i < 300; ++i) {
    wa::Bytes b(1 + rng() % 5000);
    for (auto& x : b) x = static_cast<uint8_t>(rng());
    w.push_back({static_cast<uint16_t>(rng() % 8), 53, rng() % 4 == 0, std::move(b)});
  }
  return w;
}

// Per stream: the ordered messages in order; the unordered ones as a sorted list.
std::map<std::pair<uint16_t, bool>, std::vector<wa::Bytes>> normalise(const std::vector<Sent>& msgs) {
  std::map<std::pair<uint16_t, bool>, std::vector<wa::Bytes>> out;
  for (const Sent& m : msgs) out[{m.stream, m.unordered}].push_back(m.data);
  for (auto& [key, v] : out)
    if (key.second) std::ranges::sort(v);
  return out;
}

}  // namespace

TEST(Ref, DataDeliveryMatchesUsrsctp) {
  using namespace wa::sctp;
  using namespace std::chrono_literals;
  const auto w = workload(42);
  const auto expected = normalise(w);
  enum Kind { Ours, Usr };
  for (Kind txKind : {Ours, Usr})
    for (Kind rxKind : {Ours, Usr}) {
      VirtualNet net(7);
      OursEndpoint oursTx, oursRx;
      UsrsctpEndpoint usrTx(UsrsctpEndpoint::Role::Client, net.now());
      UsrsctpEndpoint usrRx(UsrsctpEndpoint::Role::Server, net.now());
      Endpoint& tx = txKind == Ours ? static_cast<Endpoint&>(oursTx) : usrTx;
      Endpoint& rx = rxKind == Ours ? static_cast<Endpoint&>(oursRx) : usrRx;
      net.attach(Side::A, tx);
      net.attach(Side::B, rx);
      for (Side s : {Side::A, Side::B}) net.setLink(s, {.delay = 20ms, .jitter = 5ms, .loss = 0.01});
      txKind == Ours ? oursTx.assoc.connect(net.now()) : usrTx.connect();
      net.runFor(5s);
      for (const Sent& m : w) {
        bool ok = false;
        for (int tries = 0; !ok && tries < 1000; ++tries) {
          ok = txKind == Ours ? oursTx.assoc.send(m.stream, static_cast<Ppid>(m.ppid), m.data,
                                                  {.unordered = m.unordered}) == Error::None
                              : usrTx.send(m.stream, m.ppid, m.data, m.unordered);
          if (!ok) net.runFor(10ms);
        }
        ASSERT_TRUE(ok);
        net.runFor(2ms);
      }
      net.runFor(60s);
      std::vector<Sent> got;
      if (rxKind == Ours)
        for (const auto& m : oursRx.messages) got.push_back({m.stream, m.ppid, false, m.data});
      else
        for (const auto& m : usrRx.messages()) got.push_back({m.stream, m.ppid, m.unordered, m.data});
      // Our receiver does not report the U flag; take it from the workload.
      if (rxKind == Ours) {
        std::map<wa::Bytes, bool> unordered;
        for (const Sent& m : w) unordered[m.data] = m.unordered;
        for (Sent& m : got) m.unordered = unordered[m.data];
      }
      EXPECT_EQ(got.size(), w.size()) << "tx " << txKind << " rx " << rxKind;
      EXPECT_EQ(normalise(got), expected) << "tx " << txKind << " rx " << rxKind;
    }
}

// ------------------------------------------------------------------ differential: congestion control

namespace {

// Virtual seconds to move `total` bytes in 16 KiB messages over a 50 ms RTT link at `loss`.
template <class Tx, class Rx>
double transferSeconds(Tx& tx, Rx& rx, VirtualNet& net, size_t total, bool (*send)(Tx&, const wa::Bytes&),
                       size_t (*received)(const Rx&)) {
  using namespace std::chrono_literals;
  const wa::Bytes msg(16 * 1024, 0x42);
  const auto start = net.now();
  size_t queued = 0;
  while (received(rx) < total / msg.size()) {
    while (queued < total / msg.size() && send(tx, msg)) ++queued;
    net.runFor(5ms);
    if (net.now() - start > 3600s) break;
  }
  return std::chrono::duration<double>(net.now() - start).count();
}

}  // namespace

TEST(Ref, ThroughputUnderLossComparableToUsrsctp) {
  using namespace wa::sctp;
  using namespace std::chrono_literals;
  constexpr size_t kTotal = 4 * 1024 * 1024;
  for (const double loss : {0.01, 0.05}) {
    const VirtualNet::Link link{.delay = 25ms, .loss = loss};
    double ours = 0, usr = 0;
    {
      Options o;  // usrsctp's RTO defaults, so the comparison is about congestion control
      o.rtoInitial = 3000ms;
      o.rtoMin = 1000ms;
      VirtualNet net(17);
      OursEndpoint a(o), b(o);
      net.attach(Side::A, a);
      net.attach(Side::B, b);
      net.setLink(Side::A, link);
      net.setLink(Side::B, link);
      a.assoc.connect(net.now());
      net.runFor(20s);
      ASSERT_EQ(b.connected, 1);
      ours = transferSeconds<OursEndpoint, OursEndpoint>(
          a, b, net, kTotal,
          [](OursEndpoint& e, const wa::Bytes& m) { return e.assoc.send(0, Ppid::Binary, m) == Error::None; },
          [](const OursEndpoint& e) { return e.messages.size(); });
    }
    {
      VirtualNet net(17);
      UsrsctpEndpoint a(UsrsctpEndpoint::Role::Client, net.now()), b(UsrsctpEndpoint::Role::Server, net.now());
      net.attach(Side::A, a);
      net.attach(Side::B, b);
      net.setLink(Side::A, link);
      net.setLink(Side::B, link);
      a.connect();
      net.runFor(20s);
      ASSERT_TRUE(b.established());
      usr = transferSeconds<UsrsctpEndpoint, UsrsctpEndpoint>(
          a, b, net, kTotal, [](UsrsctpEndpoint& e, const wa::Bytes& m) { return e.send(0, 53, m); },
          [](const UsrsctpEndpoint& e) { return e.messages().size(); });
    }
    std::printf("loss %.0f %%: ours %.1f s, usrsctp %.1f s (goodput ratio %.2f)\n", loss * 100, ours, usr, usr / ours);
    EXPECT_GE(usr / ours, 0.9) << "loss " << loss;
  }
}
