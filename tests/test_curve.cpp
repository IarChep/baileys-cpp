#include <gtest/gtest.h>

#include "common.h"
#include "crypto/curve.h"
using namespace wa;
using namespace wa::crypto;

TEST(Curve, KeyPairShape) {
  KeyPair kp = generateKeyPair();
  EXPECT_EQ(kp.priv.size(), 32u);
  EXPECT_EQ(kp.pub.size(), 32u);  // stored without version byte
}

TEST(Curve, EcdhAgrees) {
  KeyPair a = generateKeyPair(), b = generateKeyPair();
  EXPECT_EQ(sharedKey(a.priv, b.pub), sharedKey(b.priv, a.pub));
}

TEST(Curve, XEdDsaSignVerify) {
  KeyPair kp = generateKeyPair();
  Bytes msg = {'w', 'h', 'a', 't', 's', 'a', 'p', 'p'};
  Bytes sig = sign(kp.priv, msg);
  EXPECT_EQ(sig.size(), 64u);
  EXPECT_TRUE(verify(kp.pub, msg, sig));
  msg[0] ^= 1;
  EXPECT_FALSE(verify(kp.pub, msg, sig));
}

TEST(Curve, SignalPubKeyPrefix) {
  Bytes pub(32, 7);
  Bytes prefixed = signalPubKey(pub);
  EXPECT_EQ(prefixed.size(), 33u);
  EXPECT_EQ(prefixed[0], 0x05);
}
