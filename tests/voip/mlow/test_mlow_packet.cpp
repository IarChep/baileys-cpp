// TOC, SplitRed and multiframe: the Rust toc.rs, red.rs and multiframe.rs tests.
#include <gtest/gtest.h>
#include <yyjson.h>

#include <numeric>
#include <vector>

#include "fixtures.h"
#include "voip/mlow/packet.h"

using namespace wa::voip::mlow;
using namespace wa::voip::mlow::test;

using Bytes = std::vector<uint8_t>;

namespace {

bool flag(yyjson_val* rec, const char* k) { return yyjson_get_bool(yyjson_obj_get(rec, k)); }
int num(yyjson_val* rec, const char* k) { return static_cast<int>(yyjson_get_int(yyjson_obj_get(rec, k))); }

Bytes range(int from, int to) {
  Bytes b(static_cast<size_t>(to - from));
  std::iota(b.begin(), b.end(), static_cast<uint8_t>(from));
  return b;
}
Bytes cat(Bytes a, const Bytes& b) {
  a.insert(a.end(), b.begin(), b.end());
  return a;
}
Bytes asBytes(std::span<const uint8_t> s) { return {s.begin(), s.end()}; }

}  // namespace

// All 256 bytes against the captured parse. The escape range's "ms" is the stale RFC 6716 reading
// (toc.rs explains), so it is not compared there.
TEST(MlowToc, MatchesTocVectors) {
  MLOW_NEED_FIXTURE("toc_vectors.json");
  const auto doc = fixtures::loadJson("toc_vectors.json");
  yyjson_val* arr = yyjson_doc_get_root(doc.get());
  ASSERT_EQ(yyjson_arr_size(arr), 256u);
  size_t i, n;
  yyjson_val* rec;
  yyjson_arr_foreach(arr, i, n, rec) {
    const auto b = static_cast<uint8_t>(num(rec, "b"));
    const Toc t = parseToc(b);
    EXPECT_EQ(t.stdOpus, flag(rec, "std")) << +b;
    EXPECT_EQ(t.sid, flag(rec, "sid")) << +b;
    EXPECT_EQ(t.vad, flag(rec, "vad")) << +b;
    EXPECT_EQ(t.sampleRate, num(rec, "sr")) << +b;
    if (!t.stdOpus) EXPECT_EQ(t.frameMs, num(rec, "ms")) << +b;
    EXPECT_EQ(t.fec, flag(rec, "voiced")) << +b;
    EXPECT_EQ(t.active, flag(rec, "active")) << +b;
    EXPECT_EQ(t.lowRate, flag(rec, "f2")) << +b;
    EXPECT_EQ(t.stereo, flag(rec, "f0")) << +b;
  }
}

// The escape writer (audio.rs packetize_opus_for_mlow: 0xC0 | (config & 15) << 2 | ...): CELT
// durations by the low two config bits.
TEST(MlowToc, EscapeDurations) {
  constexpr int kCeltMs[4] = {3, 5, 10, 20};
  for (int config = 16; config < 32; ++config)
    for (int low = 0; low < 4; ++low) {
      const auto b = static_cast<uint8_t>(0xC0 | (config & 15) << 2 | low);
      EXPECT_TRUE(parseToc(b).stdOpus);
      EXPECT_EQ(parseToc(b).frameMs, kCeltMs[config & 3]) << config;
    }
}

TEST(MlowRed, OneRedundantPlusMain) {
  const Bytes p = {0x85, 0x03, 0x00, 0xAA, 0xBB, 0xCC, 0x50, 0x11, 0x22, 0x33};
  RedFrame f[4];
  ASSERT_EQ(depackSplitRed(p, f), 2u);
  EXPECT_EQ(asBytes(f[0].data), (Bytes{0xAA, 0xBB, 0xCC}));
  EXPECT_EQ(f[0].timeCode, 5);
  EXPECT_FALSE(f[0].isMain);
  EXPECT_EQ(asBytes(f[1].data), (Bytes{0x50, 0x11, 0x22, 0x33}));
  EXPECT_EQ(f[1].timeCode, 0);
  EXPECT_TRUE(f[1].isMain);
  EXPECT_EQ(asBytes(redMainFrame(p)->data), asBytes(f[1].data));
  EXPECT_EQ(depackSplitRed(p, std::span(f, 1)).error(), RedError::TooManyFrames);
}

TEST(MlowRed, NoRedundantJustMain) {
  const Bytes p = {0x00, 0x50, 0x11, 0x22};
  RedFrame f[1];
  ASSERT_EQ(depackSplitRed(p, f), 1u);
  EXPECT_TRUE(f[0].isMain);
  EXPECT_EQ(asBytes(f[0].data), (Bytes{0x50, 0x11, 0x22}));
}

TEST(MlowRed, EmptyPacketErrors) { EXPECT_EQ(redMainFrame({}).error(), RedError::PktSizeZero); }

TEST(MlowRed, BareFrameIsRejected) { EXPECT_FALSE(redMainFrame(Bytes{0x90, 0x01, 0x02})); }

namespace {

Bytes envelope(const std::vector<Bytes>& frames) {
  Bytes out = {static_cast<uint8_t>(0x82 | (frames[0][0] & 0x39)), static_cast<uint8_t>(frames.size())};
  for (size_t i = 0; i + 1 < frames.size(); ++i) out.push_back(static_cast<uint8_t>(frames[i].size()));
  for (const Bytes& f : frames) out = cat(out, f);
  return out;
}

}  // namespace

TEST(MlowMultiframe, TwoFrameEnvelopeSplitsIntoTwoWholePackets) {
  const Bytes first = cat({0x50}, range(0, 40)), second = cat({0x50}, range(40, 90));
  const Bytes packet = envelope({first, second});
  EXPECT_TRUE(isMultiframe(packet));
  const auto m = splitMultiframe(packet);
  ASSERT_TRUE(m);
  ASSERT_EQ(m->count, 2u);
  EXPECT_EQ(asBytes(m->frames[0]), first);
  EXPECT_EQ(asBytes(m->frames[1]), second);
}

TEST(MlowMultiframe, IndicatorIsNotReachableAsAnOrdinaryToc) {
  int envelopes = 0;
  for (int b = 0; b < 256; ++b) {
    const auto byte = static_cast<uint8_t>(b);
    if (!isMultiframe(Bytes{byte, 0x01, 0xaa})) continue;
    ++envelopes;
    const Toc toc = parseToc(byte);
    EXPECT_TRUE(toc.sid) << b;
    EXPECT_FALSE(toc.stdOpus) << b;
    EXPECT_EQ(byte & 0x02, 0x02);
    EXPECT_FALSE(toc.fec) << b;
  }
  EXPECT_EQ(envelopes, 32);
}

TEST(MlowMultiframe, SingleBytePayloadIsNeverAnEnvelope) { EXPECT_FALSE(isMultiframe(Bytes{0x92})); }

TEST(MlowMultiframe, FrameCountOutsideTheAcceptedRangeIsRefused) {
  for (const uint8_t count : {0, 19, 63})
    EXPECT_EQ(splitMultiframe(cat({0x92, count}, range(0, 40))).error(), MultiframeError::BadFrameCount);
}

TEST(MlowMultiframe, LengthThatRunsPastTheEndIsRefused) {
  EXPECT_EQ(splitMultiframe(cat({0x92, 0x02, 200}, range(0, 10))).error(), MultiframeError::LengthOverrun);
}

TEST(MlowMultiframe, NothingLeftForTheLastFrameIsRefused) {
  EXPECT_EQ(splitMultiframe(cat({0x92, 0x02, 10}, range(0, 10))).error(), MultiframeError::EmptySubFrame);
}

TEST(MlowMultiframe, TwoByteLengthIsDecodedTheOpusWay) {
  Bytes packet = {0x92, 0x02, 252, 1};
  for (int i = 0; i < 300; ++i) packet.push_back(static_cast<uint8_t>(i));
  const auto m = splitMultiframe(packet);
  ASSERT_TRUE(m);
  EXPECT_EQ(m->frames[0].size(), 256u);
  EXPECT_EQ(m->frames[1].size(), 300u - 256u);
}

TEST(MlowMultiframe, DeclaredPaddingIsRemovedFromTheLastFrame) {
  const auto m = splitMultiframe(cat({0x92, 0x41, 4}, range(0, 20)));
  ASSERT_TRUE(m);
  ASSERT_EQ(m->count, 1u);
  EXPECT_EQ(m->frames[0].size(), 16u);
}

TEST(MlowMultiframe, PaddingThatOverrunsIsRefused) {
  EXPECT_EQ(splitMultiframe(cat({0x92, 0x41, 200}, range(0, 10))).error(), MultiframeError::LengthOverrun);
}

TEST(MlowMultiframe, TruncatedEnvelopeIsRefused) {
  EXPECT_EQ(splitMultiframe(Bytes{0x92}).error(), MultiframeError::Truncated);
  EXPECT_EQ(splitMultiframe(Bytes{0x92, 0x02}).error(), MultiframeError::Truncated);
  EXPECT_EQ(splitMultiframe(Bytes{0x92, 0x02, 5}).error(), MultiframeError::LengthOverrun);
}

TEST(MlowMultiframe, EveryShortInputSplitsSanelyOrIsRefused) {
  int ok = 0, refused = 0;
  for (int count = 0; count < 256; ++count)
    for (size_t len = 0; len < 24; ++len) {
      Bytes packet = {0x92, static_cast<uint8_t>(count)};
      for (size_t i = 0; i < len; ++i) packet.push_back(static_cast<uint8_t>(i % 253));
      const auto m = splitMultiframe(packet);
      if (!m) {
        ++refused;
        continue;
      }
      ++ok;
      EXPECT_TRUE(m->count >= 1 && m->count <= kMaxMultiframes);
      size_t total = 0;
      for (size_t i = 0; i < m->count; ++i) {
        EXPECT_FALSE(m->frames[i].empty());
        total += m->frames[i].size();
      }
      EXPECT_LE(total, packet.size());
    }
  EXPECT_GT(ok, 0);
  EXPECT_GT(refused, 0);
}
