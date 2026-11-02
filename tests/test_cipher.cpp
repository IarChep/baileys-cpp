#include <gtest/gtest.h>
#include "common.h"
#include "crypto/cipher.h"
using namespace wa;
using namespace wa::crypto;

TEST(Cipher, Sha256Empty) {
  EXPECT_EQ(toHex(sha256({})), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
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
  EXPECT_EQ(aesGcmDecrypt(ct, key, iv, aad).value(), pt);
}

TEST(Cipher, AesGcmTamperFails) {
  Bytes key(32, 0x42), iv(12, 0x24), aad{};
  Bytes ct = aesGcmEncrypt({'x'}, key, iv, aad);
  ct[0] ^= 0xff;
  auto bad = aesGcmDecrypt(ct, key, iv, aad);
  ASSERT_FALSE(bad);
  EXPECT_EQ(bad.error().statusCode, 400);
}

TEST(Cipher, Sha512Abc) {
  EXPECT_EQ(toHex(sha512({'a', 'b', 'c'})),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
}

TEST(Cipher, Md5Abc) { EXPECT_EQ(toHex(md5({'a', 'b', 'c'})), "900150983cd24fb0d6963f7d28e17f72"); }

TEST(Cipher, HmacSha256Rfc4231Case2) {
  Bytes key{'J', 'e', 'f', 'e'};
  std::string msg = "what do ya want for nothing?";
  EXPECT_EQ(toHex(hmacSha256(key, Bytes(msg.begin(), msg.end()))),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
}

TEST(Cipher, AesCbcNistSp80038aWithPkcs7) {
  // SP 800-38A F.2.5 (CBC-AES256) first block; PKCS#7 then adds one block.
  Bytes key = fromHex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
  Bytes iv = fromHex("000102030405060708090a0b0c0d0e0f");
  Bytes pt = fromHex("6bc1bee22e409f96e93d7e117393172a");
  Bytes ct = aesCbcEncrypt(pt, key, iv);
  ASSERT_EQ(ct.size(), 32u);
  EXPECT_EQ(toHex(Bytes(ct.begin(), ct.begin() + 16)), "f58c4c04d6e5f1ba779eabfb5f7bfbd6");
  EXPECT_EQ(aesCbcDecrypt(ct, key, iv).value(), pt);
  ct[31] ^= 1;  // corrupts the padding block
  EXPECT_FALSE(aesCbcDecrypt(ct, key, iv));
}

TEST(Cipher, AesGcmNistVector) {
  // GCM spec test case 16 (AES-256, 60-byte PT, 20-byte AAD).
  Bytes key = fromHex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
  Bytes iv = fromHex("cafebabefacedbaddecaf888");
  Bytes pt = fromHex(
      "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
  Bytes aad = fromHex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
  EXPECT_EQ(toHex(aesGcmEncrypt(pt, key, iv, aad)),
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
            "76fc6ece0f4e1768cddf8853bb2d551b");
}

// Streaming primitives (media files) must match the one-shot ones for any split.
TEST(CipherStream, AesCbcAndShaMatchOneShot) {
  const Bytes key = wa::crypto::randomBytes(32), iv = wa::crypto::randomBytes(16);
  for (size_t len : {0u, 1u, 15u, 16u, 17u, 100u, 4096u, 5000u}) {
    const Bytes plain = wa::crypto::randomBytes(len);
    for (size_t step : {1u, 7u, 16u, 1000u}) {
      wa::crypto::AesCbcStream enc(key, iv, true);
      wa::crypto::Sha256Stream sha;
      wa::crypto::Sha256Stream mac(&key);
      Bytes ct;
      for (size_t i = 0; i < plain.size(); i += step) {
        const size_t n = std::min(step, plain.size() - i);
        const Bytes part = enc.update({plain.data() + i, n});
        ct.insert(ct.end(), part.begin(), part.end());
        sha.update({plain.data() + i, n});
        mac.update({plain.data() + i, n});
      }
      const Bytes tail = enc.finish().value();
      ct.insert(ct.end(), tail.begin(), tail.end());
      EXPECT_EQ(ct, wa::crypto::aesCbcEncrypt(plain, key, iv));
      EXPECT_EQ(sha.digest(), wa::crypto::sha256(plain));
      EXPECT_EQ(mac.digest(), wa::crypto::hmacSha256(key, plain));

      wa::crypto::AesCbcStream dec(key, iv, false);
      Bytes back;
      for (size_t i = 0; i < ct.size(); i += step) {
        const Bytes part = dec.update({ct.data() + i, std::min(step, ct.size() - i)});
        back.insert(back.end(), part.begin(), part.end());
      }
      const Bytes last = dec.finish().value();
      back.insert(back.end(), last.begin(), last.end());
      EXPECT_EQ(back, plain);
    }
  }
  // corrupted padding is rejected on finish()
  Bytes ct = wa::crypto::aesCbcEncrypt(Bytes(20, 1), key, iv);
  ct.back() ^= 0xff;
  wa::crypto::AesCbcStream dec(key, iv, false);
  (void)dec.update(ct);
  EXPECT_FALSE(dec.finish());
}

// The precomputed-key HMAC must match the one-shot one for any key length
// (RFC 2104: keys over one block are hashed first) and any split of the data.
TEST(Cipher, HmacSha256PrecomputedKey) {
  // RFC 4231 case 6: 131-byte key
  const Bytes longKey(131, 0xaa);
  const std::string msg = "Test Using Larger Than Block-Size Key - Hash Key First";
  const Bytes data(msg.begin(), msg.end());
  EXPECT_EQ(toHex(hmacSha256(longKey, data)), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
  for (size_t keyLen : {0u, 1u, 32u, 64u, 65u, 200u}) {
    const Bytes key = randomBytes(keyLen);
    const HmacSha256 h(key);
    EXPECT_EQ(h.mac(data), hmacSha256(key, data));
    EXPECT_EQ(h.mac(data), hmacSha256(key, data));  // reusable
    const std::span<const uint8_t> all(data);
    EXPECT_EQ(h.mac({all.first(5), all.subspan(5, 20), all.subspan(25)}), hmacSha256(key, data));
  }
}

TEST(Cipher, HkdfLengths) {
  // RFC 5869 case 3: empty salt and info
  EXPECT_EQ(toHex(hkdf(Bytes(22, 0x0b), 42, {}, {})),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
  const Bytes ikm = randomBytes(32), salt = randomBytes(32), info = {1, 2, 3};
  const Bytes full = hkdf(ikm, 200, salt, info);
  for (size_t n : {1u, 31u, 32u, 33u, 64u, 100u})
    EXPECT_EQ(hkdf(ikm, n, salt, info), Bytes(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(n)));
}

// Empty inputs and outputs: an empty Bytes has data() == nullptr, which must
// never reach mbedTLS (memcpy(dst, NULL, 0) is undefined behaviour; UBSan
// reports it). Every primitive is exercised with empty data here.
TEST(Cipher, EmptyBuffersNeverReachMbedtlsAsNull) {
  const Bytes empty;
  const Bytes key(32, 0x11), iv(16, 0x22), gcmIv(12, 0x33);
  EXPECT_EQ(sha256(empty).size(), 32u);
  EXPECT_EQ(sha512(empty).size(), 64u);
  EXPECT_EQ(md5(empty).size(), 16u);
  EXPECT_EQ(hmacSha256(key, empty).size(), 32u);
  EXPECT_EQ(hmacSha256(empty, empty).size(), 32u);
  EXPECT_EQ(hmacSha512(key, empty).size(), 64u);
  EXPECT_EQ(hkdf(empty, 32, empty, empty).size(), 32u);
  EXPECT_TRUE(aesCtr(empty, key, iv).empty());
  const Bytes cbc = aesCbcEncrypt(empty, key, iv);
  EXPECT_EQ(cbc.size(), 16u);  // one block of PKCS#7 padding
  EXPECT_TRUE(aesCbcDecrypt(cbc, key, iv).value().empty());
  const Bytes gcm = aesGcmEncrypt(empty, key, gcmIv, empty);
  EXPECT_EQ(gcm.size(), 16u);  // tag only
  EXPECT_TRUE(aesGcmDecrypt(gcm, key, gcmIv, empty).value().empty());
  EXPECT_EQ(pbkdf2Sha256(empty, empty, 1, 32).size(), 32u);
  EXPECT_EQ(HmacSha256(key).mac(std::span<const uint8_t>{}).size(), 32u);
  AesCbcStream enc(key, iv, true, true);
  EXPECT_TRUE(enc.update({}).empty());
  EXPECT_EQ(enc.finish().value().size(), 16u);
  Sha256Stream sha;
  sha.update({});
  EXPECT_EQ(sha.digest(), sha256(empty));
}
