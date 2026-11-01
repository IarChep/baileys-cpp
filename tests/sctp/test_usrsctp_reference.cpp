// The usrsctp oracle on the virtual network: two usrsctp endpoints must
// associate before any of our SCTP code is trusted against them.
#include <gtest/gtest.h>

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
