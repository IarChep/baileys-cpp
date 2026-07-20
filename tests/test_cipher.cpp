#include <gtest/gtest.h>
#include "crypto/cipher.h"
#include "common.h"
using namespace wa;
using namespace wa::crypto;

TEST(Cipher, Sha256Empty) {
  EXPECT_EQ(toHex(sha256({})),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST(Cipher, HkdfRfc5869Case1) {
  Bytes ikm(22, 0x0b);
  Bytes salt = fromHex("000102030405060708090a0b0c");
  Bytes info = fromHex("f0f1f2f3f4f5f6f7f8f9");
  Bytes okm = hkdf(ikm, 42, salt, info);
  EXPECT_EQ(toHex(okm),
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    "34007208d5b887185865");
}

TEST(Cipher, AesGcmRoundTrip) {
  Bytes key(32, 0x42), iv(12, 0x24), aad = {1, 2, 3};
  Bytes pt = {'h', 'e', 'l', 'l', 'o'};
  Bytes ct = aesGcmEncrypt(pt, key, iv, aad);
  EXPECT_EQ(ct.size(), pt.size() + 16);
  EXPECT_EQ(aesGcmDecrypt(ct, key, iv, aad), pt);
}

TEST(Cipher, AesGcmTamperFails) {
  Bytes key(32, 0x42), iv(12, 0x24), aad{};
  Bytes ct = aesGcmEncrypt({'x'}, key, iv, aad);
  ct[0] ^= 0xff;
  EXPECT_THROW(aesGcmDecrypt(ct, key, iv, aad), std::exception);
}
