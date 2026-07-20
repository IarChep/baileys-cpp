#include <gtest/gtest.h>
#include "WAProto.pb.h"

TEST(Proto, HandshakeClientHelloRoundTrip) {
  proto::HandshakeMessage msg;
  const std::string eph(32, '\x01');
  msg.mutable_clienthello()->set_ephemeral(eph);

  std::string wire;
  ASSERT_TRUE(msg.SerializeToString(&wire));

  proto::HandshakeMessage back;
  ASSERT_TRUE(back.ParseFromString(wire));
  EXPECT_EQ(back.clienthello().ephemeral(), eph);
}
