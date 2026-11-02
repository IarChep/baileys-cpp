#include <gtest/gtest.h>

#include "common.h"
#include "crypto/cipher.h"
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
  EXPECT_EQ(sharedKey(a.priv, b.pub).value(), sharedKey(b.priv, a.pub).value());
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

// keyPairFromPrivate takes the Edwards fixed-base route; it must give the
// X25519 ladder's public key for every scalar, clamped or not.
TEST(Curve, PublicKeyMatchesX25519Ladder) {
  const Bytes basePoint = [] {
    Bytes b(32, 0);
    b[0] = 9;
    return b;
  }();
  for (int i = 0; i < 200; ++i) {
    Bytes priv = randomBytes(32);
    if (i % 2) priv[31] |= 0x80;  // unclamped, as Node may store it
    if (i == 0) priv.assign(32, 0);
    if (i == 1) priv.assign(32, 0xff);
    const KeyPair kp = keyPairFromPrivate(priv);
    EXPECT_EQ(kp.pub, sharedKey(priv, basePoint).value()) << toHex(priv);
  }
}
