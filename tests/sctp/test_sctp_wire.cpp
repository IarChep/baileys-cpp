// SCTP wire format: CRC32C (RFC 3720 B.4 vectors), packet/chunk views and
// builders, serial-number arithmetic (RFC 1982).
#include <gtest/gtest.h>

#include <random>

#include "common.h"
#include "hex.h"
#include "sctp/crc32c.h"
#include "sctp/tsn.h"
#include "sctp/wire.h"

using namespace wa;
using namespace wa::sctp;
using wa::sctp::test::hex;

TEST(Crc32c, Rfc3720VectorsB4) {
  EXPECT_EQ(crc32c(Bytes(32, 0x00)), 0x8a9136aau);
  EXPECT_EQ(crc32c(Bytes(32, 0xff)), 0x62a8ab43u);
  Bytes inc(32), dec(32);
  for (int i = 0; i < 32; ++i) {
    inc[static_cast<size_t>(i)] = static_cast<uint8_t>(i);
    dec[static_cast<size_t>(i)] = static_cast<uint8_t>(31 - i);
  }
  EXPECT_EQ(crc32c(inc), 0x46dd794eu);
  EXPECT_EQ(crc32c(dec), 0x113fdb5cu);
  EXPECT_EQ(crc32c(hex("01c00000000000000000000000000000140000000000040000000014000000182800000000000000020000"
                       "0000000000")),
            0xd9963a56u);
  EXPECT_EQ(crc32c(Bytes{}), 0u);
}

TEST(Crc32c, HardwareEqualsSoftware) {
  std::mt19937 rng(1);
  Bytes buf(9100);
  for (auto& b : buf) b = static_cast<uint8_t>(rng());
  for (int i = 0; i < 10000; ++i) {
    const size_t start = rng() % 64, len = rng() % 9000;
    const std::span<const uint8_t> s(buf.data() + start, len);
    ASSERT_EQ(crc32c(s), crc32cSoftware(s)) << "start " << start << " len " << len;
  }
}

TEST(Tsn, SerialArithmeticAtWrap) {
  static_assert(tsnLess(0xffffffffu, 0u));
  static_assert(tsnLess(1u, 2u));
  static_assert(!tsnLess(2u, 1u));
  static_assert(!tsnLess(5u, 5u));
  static_assert(!tsnLess(0u, 0x80000000u));  // RFC 1982's undefined half: pinned to false both ways
  static_assert(!tsnLess(0x80000000u, 0u));
  static_assert(tsnLessEq(7u, 7u));
  static_assert(ssnLess(uint16_t{0xffff}, uint16_t{0}));
  static_assert(tsnDistance(0xfffffffeu, 1u) == 3);
}

namespace {

// INIT with Supported Extensions, Forward-TSN-Supported and one unknown parameter.
Bytes sampleInit() {
  PacketBuilder b(0x1388, 0x1389, 0);
  InitChunk init{
      .initiateTag = 0x11223344, .aRwnd = 0x100000, .outStreams = 65535, .inStreams = 65535, .initialTsn = 0xfffffff0};
  init.params.push_back({kParamSupportedExtensions, {0x82, 0xc0, 0x40, 0xc2}});
  init.params.push_back({kParamForwardTsnSupported, {}});
  init.params.push_back({0x8123, {1, 2, 3}});
  EXPECT_TRUE(b.add(init));
  return b.finish();
}

}  // namespace

TEST(Wire, InitRoundTrips) {
  const Bytes wire = sampleInit();
  const auto p = PacketView::parse(wire, true);
  ASSERT_TRUE(p);
  EXPECT_EQ(p->header().srcPort, 0x1388);
  EXPECT_EQ(p->header().dstPort, 0x1389);
  EXPECT_EQ(p->header().vtag, 0u);
  ASSERT_EQ(p->chunks().size(), 1u);
  const ChunkView& c = p->chunks()[0];
  EXPECT_EQ(c.type, ChunkType::Init);
  const auto init = InitChunkView::parse(c);
  ASSERT_TRUE(init);
  EXPECT_EQ(init->initiateTag, 0x11223344u);
  EXPECT_EQ(init->aRwnd, 0x100000u);
  EXPECT_EQ(init->outStreams, 65535);
  EXPECT_EQ(init->initialTsn, 0xfffffff0u);
  std::vector<uint16_t> types;
  for (const ParamView& prm : init->params) types.push_back(prm.type);
  EXPECT_EQ(types, (std::vector<uint16_t>{kParamSupportedExtensions, kParamForwardTsnSupported, 0x8123}));
  EXPECT_EQ(Bytes(init->params[2].value.begin(), init->params[2].value.end()), (Bytes{1, 2, 3}));
  // Generic rebuild from the views is byte-identical (padding and CRC included).
  PacketBuilder again(p->header().srcPort, p->header().dstPort, p->header().vtag);
  for (const ChunkView& ch : p->chunks()) ASSERT_TRUE(again.addRaw(ch.type, ch.flags, ch.value));
  EXPECT_EQ(again.finish(), wire);
}

TEST(Wire, DataSackAndIDataViews) {
  PacketBuilder b(1, 2, 0xabcdef01);
  ASSERT_TRUE(b.add(DataChunk{.tsn = 7,
                              .stream = 3,
                              .ssn = 9,
                              .ppid = 53,
                              .unordered = true,
                              .beginning = true,
                              .ending = false,
                              .payload = Bytes{'h', 'i'}}));
  ASSERT_TRUE(b.add(SackChunk{.cumTsnAck = 100, .aRwnd = 5000, .gaps = {{2, 3}, {5, 9}}, .duplicates = {77}}));
  ASSERT_TRUE(b.add(IDataChunk{.tsn = 8,
                               .stream = 4,
                               .mid = 12,
                               .ppidOrFsn = 51,
                               .unordered = false,
                               .beginning = true,
                               .ending = true,
                               .payload = Bytes(5, 'x')}));
  const Bytes wire = b.finish();
  const auto p = PacketView::parse(wire, true);
  ASSERT_TRUE(p);
  ASSERT_EQ(p->chunks().size(), 3u);
  const auto d = DataChunkView::parse(p->chunks()[0]);
  ASSERT_TRUE(d);
  EXPECT_EQ(d->tsn, 7u);
  EXPECT_EQ(d->stream, 3);
  EXPECT_EQ(d->ssn, 9);
  EXPECT_EQ(d->ppid, 53u);
  EXPECT_TRUE(d->unordered);
  EXPECT_TRUE(d->beginning);
  EXPECT_FALSE(d->ending);
  EXPECT_EQ(Bytes(d->payload.begin(), d->payload.end()), (Bytes{'h', 'i'}));
  const auto s = SackChunkView::parse(p->chunks()[1]);
  ASSERT_TRUE(s);
  EXPECT_EQ(s->cumTsnAck, 100u);
  EXPECT_EQ(s->aRwnd, 5000u);
  ASSERT_EQ(s->gaps.size(), 2u);
  EXPECT_EQ(s->gaps[1].start, 5);
  EXPECT_EQ(s->gaps[1].end, 9);
  EXPECT_EQ(std::vector<uint32_t>(s->duplicates.begin(), s->duplicates.end()), (std::vector<uint32_t>{77}));
  const auto i = IDataChunkView::parse(p->chunks()[2]);
  ASSERT_TRUE(i);
  EXPECT_EQ(i->mid, 12u);
  EXPECT_EQ(i->ppidOrFsn, 51u);
  EXPECT_EQ(i->payload.size(), 5u);
}

TEST(Wire, BuilderRefusesWhatDoesNotFit) {
  PacketBuilder b(1, 2, 3, 100);
  EXPECT_TRUE(b.add(DataChunk{.tsn = 1, .payload = Bytes(50, 0)}));
  EXPECT_FALSE(b.add(DataChunk{.tsn = 2, .payload = Bytes(50, 0)}));
  EXPECT_LE(b.finish().size(), 100u);
}

TEST(Wire, RejectsMalformed) {
  const Bytes good = sampleInit();
  Bytes badCrc = good;
  badCrc[8] ^= 1;
  EXPECT_FALSE(PacketView::parse(badCrc, true));
  EXPECT_TRUE(PacketView::parse(badCrc, false)) << "CRC check is the caller's choice (offload)";
  EXPECT_FALSE(PacketView::parse(Bytes(good.begin(), good.begin() + 11), false));
  Bytes shortLen = good;
  shortLen[14] = 0;
  shortLen[15] = 3;  // chunk length < 4
  EXPECT_FALSE(PacketView::parse(shortLen, false));
  Bytes pastEnd = good;
  pastEnd[14] = 0x10;  // length far past the packet
  EXPECT_FALSE(PacketView::parse(pastEnd, false));
  Bytes noChunks(good.begin(), good.begin() + 12);
  EXPECT_TRUE(PacketView::parse(noChunks, false)) << "a header-only packet parses (and carries nothing)";
  EXPECT_FALSE(DataChunkView::parse(ChunkView{ChunkType::Data, 0, std::span<const uint8_t>(good.data(), 5)}));
  EXPECT_FALSE(SackChunkView::parse(ChunkView{ChunkType::Sack, 0, std::span<const uint8_t>(good.data(), 11)}));
}

TEST(Wire, UnknownChunkActionsFromTheTypeBits) {
  EXPECT_EQ(unknownChunkAction(0x3f), UnknownAction::Stop);
  EXPECT_EQ(unknownChunkAction(0x7f), UnknownAction::StopAndReport);
  EXPECT_EQ(unknownChunkAction(0xbf), UnknownAction::Skip);
  EXPECT_EQ(unknownChunkAction(0xff), UnknownAction::SkipAndReport);
  EXPECT_EQ(unknownParamAction(0x3fff), UnknownAction::Stop);
  EXPECT_EQ(unknownParamAction(0xffff), UnknownAction::SkipAndReport);
}

TEST(Crc32c, ExtendEqualsOneShot) {
  const Bytes a = hex("0102030405060708090a"), b = hex("ffeeddccbbaa99887766554433221100aa");
  Bytes ab = a;
  ab.insert(ab.end(), b.begin(), b.end());
  EXPECT_EQ(crc32cExtend(crc32c(a), b), crc32c(ab));
  EXPECT_EQ(crc32cExtend(0, ab), crc32c(ab));
}
