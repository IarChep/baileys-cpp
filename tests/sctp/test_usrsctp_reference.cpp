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
