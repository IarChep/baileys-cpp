#include <gtest/gtest.h>
#include "noise/noise_handler.h"
#include "crypto/curve.h"
using namespace wa;
using namespace wa::noise;

TEST(Noise, FrameHasIntroHeaderOnceThenLengthPrefix) {
  NoiseHandler h(crypto::generateKeyPair(), Bytes{87, 65, 6, 3});
  Bytes f1 = h.encodeFrame(Bytes{0xAA, 0xBB});
  // intro header (4) + 3-byte length + 2 payload
  EXPECT_EQ(f1.size(), 4u + 3u + 2u);
  EXPECT_EQ((Bytes(f1.begin(), f1.begin() + 4)), (Bytes{87, 65, 6, 3}));
  Bytes f2 = h.encodeFrame(Bytes{0xCC});
  EXPECT_EQ(f2.size(), 3u + 1u);  // no intro header second time
}

TEST(Noise, DecodeFrameReassemblesSplitBytes) {
  NoiseHandler h(crypto::generateKeyPair(), Bytes{87, 65, 6, 3});
  Bytes payload{1, 2, 3, 4};
  // build an inbound (pre-transport) frame: 3-byte length + payload
  Bytes frame{0, 0, 4, 1, 2, 3, 4};
  std::vector<Bytes> got;
  auto cb = [&](Bytes f) { got.push_back(f); };
  h.decodeFrame(Bytes(frame.begin(), frame.begin() + 2), cb);  // partial
  EXPECT_TRUE(got.empty());
  h.decodeFrame(Bytes(frame.begin() + 2, frame.end()), cb);    // rest
  ASSERT_EQ(got.size(), 1u);
  EXPECT_EQ(got[0], payload);
}
