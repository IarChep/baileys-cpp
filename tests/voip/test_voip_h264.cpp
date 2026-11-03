// H.264 packetization and reassembly (src/voip/h264): the packetization rules of
// whatsapp-rust h264.rs, the loss handling of meowcaller rtp/h264.go.
#include <gtest/gtest.h>

#include <algorithm>
#include <fstream>
#include <iterator>
#include <vector>

#include "utils/wrapping.h"
#include "voip/h264.h"

using namespace wa;
using namespace wa::voip;

namespace {

// A NAL of `size` bytes: header (forbidden 0, NRI 3, type), then a filler with no start code.
Bytes nal(uint8_t type, size_t size, uint8_t first = 0x88) {
  Bytes n(size, 0xab);
  n[0] = static_cast<uint8_t>(0x60 | type);
  if (size > 1) n[1] = first;  // a slice: first_mb_in_slice == 0 when the top bit is set
  for (size_t i = 2; i < size; ++i) n[i] = static_cast<uint8_t>(0x40 + i % 61);
  return n;
}

Bytes annexB(const std::vector<Bytes>& nals) {
  Bytes out;
  for (const auto& n : nals) {
    out.insert(out.end(), {0, 0, 0, 1});
    out.insert(out.end(), n.begin(), n.end());
  }
  return out;
}

struct Pushed {
  std::vector<H264Depacketizer::AccessUnit> aus;
  int keyframeRequests = 0;
};

// Feeds one access unit's payloads with consecutive sequence numbers.
void feed(H264Depacketizer& d, uint16_t& seq, uint32_t ts, const std::vector<Bytes>& payloads, Pushed& out,
          bool marker = true) {
  for (size_t i = 0; i < payloads.size(); ++i) {
    auto r = d.push(seq, ts, marker && i + 1 == payloads.size(), payloads[i]);
    seq = utils::wrappingAdd(seq, uint16_t{1});
    out.keyframeRequests += r.keyframeNeeded;
    for (auto& au : r.accessUnits) out.aus.push_back(std::move(au));
  }
}

}  // namespace

TEST(VoipH264, SplitAnnexBStartCodes) {
  const Bytes a = nal(kNalSps, 6), b = nal(kNalIdr, 9);
  Bytes buf{0, 0, 1};
  buf.insert(buf.end(), a.begin(), a.end());
  buf.insert(buf.end(), {0, 0, 0, 1});
  buf.insert(buf.end(), b.begin(), b.end());
  buf.insert(buf.end(), {0, 0});  // trailing zeros
  const auto nals = splitAnnexB(buf);
  ASSERT_EQ(nals.size(), 2u);
  EXPECT_EQ(Bytes(nals[0].begin(), nals[0].end()), a);
  EXPECT_EQ(Bytes(nals[1].begin(), nals[1].end()), b);
  EXPECT_TRUE(splitAnnexB({}).empty());
  EXPECT_EQ(nalType(b), kNalIdr);
  EXPECT_TRUE(auHasIdr(buf));
  EXPECT_FALSE(auHasIdr(annexB({nal(1, 20)})));
}

TEST(VoipH264, PacketizeDropsAudAndLeadingSei) {
  const Bytes sps = nal(kNalSps, 10), pps = nal(kNalPps, 4), idr = nal(kNalIdr, 100), tailSei = nal(kNalSei, 5);
  const auto p = packetizeAu(annexB({nal(kNalAud, 2), nal(kNalSei, 7), sps, pps, idr, tailSei}));
  ASSERT_EQ(p.size(), 3u);
  // STAP-A of SPS + PPS: indicator, then 16-bit sizes
  Bytes stap{0x60 | 24, 0, 10};
  stap.insert(stap.end(), sps.begin(), sps.end());
  stap.insert(stap.end(), {0, 4});
  stap.insert(stap.end(), pps.begin(), pps.end());
  EXPECT_EQ(p[0], stap);
  EXPECT_EQ(p[1], idr);
  EXPECT_EQ(p[2][0] & 0x1f, 24) << "a SEI after the slices is kept, aggregated";
}

TEST(VoipH264, FuASplitsEvenly) {
  const Bytes idr = nal(kNalIdr, 2000);
  const auto p = packetizeAu(annexB({idr}));
  ASSERT_EQ(p.size(), 3u);  // 1999 body bytes over ceil(1999 / 958) fragments
  EXPECT_EQ(p[0].size(), 2u + 667);
  EXPECT_EQ(p[1].size(), 2u + 666);
  EXPECT_EQ(p[2].size(), 2u + 666);
  for (size_t i = 0; i < p.size(); ++i) {
    EXPECT_EQ(p[i][0], 0x60 | 28);
    EXPECT_EQ(p[i][1] & 0x1f, kNalIdr);
    EXPECT_EQ((p[i][1] & 0x80) != 0, i == 0);
    EXPECT_EQ((p[i][1] & 0x40) != 0, i == 2);
  }
  EXPECT_EQ(packetizeAu(annexB({nal(kNalIdr, 960)})).size(), 1u);
  EXPECT_EQ(packetizeAu(annexB({nal(kNalIdr, 961)})).size(), 2u);
}

TEST(VoipH264, RoundTripIsByteIdentical) {
  const Bytes au1 = annexB({nal(kNalSps, 12), nal(kNalPps, 5), nal(kNalIdr, 3000), nal(kNalIdr, 500, 0x40)});
  const Bytes au2 = annexB({nal(1, 1500)});
  H264Depacketizer d;
  uint16_t seq = 65530;  // across the wrap
  Pushed got;
  feed(d, seq, 0, packetizeAu(au1), got);
  feed(d, seq, 6000, packetizeAu(au2), got);
  ASSERT_EQ(got.aus.size(), 2u);
  EXPECT_EQ(got.aus[0].annexB, au1);
  EXPECT_EQ(got.aus[0].timestamp, 0u);
  EXPECT_EQ(got.aus[1].annexB, au2);
  EXPECT_EQ(got.aus[1].timestamp, 6000u);
  EXPECT_EQ(got.keyframeRequests, 0);
}

TEST(VoipH264, NewTimestampClosesAnAccessUnitWithoutMarker) {
  const Bytes au1 = annexB({nal(kNalIdr, 50)}), au2 = annexB({nal(1, 40)});
  H264Depacketizer d;
  uint16_t seq = 1;
  Pushed got;
  feed(d, seq, 0, packetizeAu(au1), got, false);
  EXPECT_TRUE(got.aus.empty());
  feed(d, seq, 3000, packetizeAu(au2), got);
  ASSERT_EQ(got.aus.size(), 2u);
  EXPECT_EQ(got.aus[0].annexB, au1);
  EXPECT_EQ(got.aus[1].annexB, au2);
}

TEST(VoipH264, LatePacketOfClosedAccessUnitIgnored) {
  const Bytes au1 = annexB({nal(kNalIdr, 50)}), au2 = annexB({nal(1, 40)});
  H264Depacketizer d;
  Pushed got;
  auto r = d.push(1, 0, true, packetizeAu(au1)[0]);
  ASSERT_EQ(r.accessUnits.size(), 1u);
  r = d.push(1, 0, true, packetizeAu(au1)[0]);  // duplicate / late
  EXPECT_TRUE(r.accessUnits.empty());
  EXPECT_FALSE(r.keyframeNeeded);
  r = d.push(2, 3000, true, packetizeAu(au2)[0]);
  ASSERT_EQ(r.accessUnits.size(), 1u);
  EXPECT_EQ(r.accessUnits[0].annexB, au2);
  EXPECT_FALSE(r.keyframeNeeded);
}

TEST(VoipH264, GapDropsUntilIdrAndReportsOnce) {
  H264Depacketizer d;
  uint16_t seq = 1;
  Pushed got;
  feed(d, seq, 0, packetizeAu(annexB({nal(kNalIdr, 80)})), got);
  ASSERT_EQ(got.aus.size(), 1u);
  const auto delta = packetizeAu(annexB({nal(1, 2500)}));  // 3 FU-A fragments
  ASSERT_EQ(delta.size(), 3u);
  got.keyframeRequests += d.push(seq, 3000, false, delta[0]).keyframeNeeded;
  seq += 2;  // the middle fragment is lost
  got.keyframeRequests += d.push(seq++, 3000, true, delta[2]).keyframeNeeded;
  feed(d, seq, 6000, packetizeAu(annexB({nal(1, 30)})), got);  // still broken: not delivered
  ++seq;                                                       // another gap, same loss episode
  feed(d, seq, 9000, packetizeAu(annexB({nal(1, 30)})), got);
  EXPECT_EQ(got.aus.size(), 1u);
  EXPECT_EQ(got.keyframeRequests, 1);
  const Bytes idr = annexB({nal(kNalIdr, 60)});
  feed(d, ++seq, 12000, packetizeAu(idr), got);
  ASSERT_EQ(got.aus.size(), 2u);
  EXPECT_EQ(got.aus[1].annexB, idr);
}

TEST(VoipH264, MalformedPayloadsAreDropped) {
  H264Depacketizer d;
  for (const Bytes& p : {Bytes{}, Bytes{0x00}, Bytes{0x7c}, Bytes{0x78, 0, 9, 1}, Bytes{0x7c, 0x45}})
    EXPECT_TRUE(d.push(1, 0, true, p).accessUnits.empty());
}

TEST(VoipH264, AccessUnitSplitterCutsAtNewPicture) {
  const Bytes au1 = annexB({nal(kNalSps, 9), nal(kNalPps, 4), nal(kNalIdr, 300), nal(kNalIdr, 200, 0x40)});
  const Bytes au2 = annexB({nal(1, 150)});
  const Bytes au3 = annexB({nal(kNalAud, 2, 0x10), nal(1, 120)});
  Bytes stream = au1;
  stream.insert(stream.end(), au2.begin(), au2.end());
  stream.insert(stream.end(), au3.begin(), au3.end());
  AccessUnitSplitter s;
  std::vector<Bytes> aus;
  for (size_t at = 0; at < stream.size(); at += 7) {
    auto out = s.push(std::span(stream).subspan(at, std::min<size_t>(7, stream.size() - at)));
    aus.insert(aus.end(), out.begin(), out.end());
  }
  for (auto& last : s.flush()) aus.push_back(std::move(last));
  ASSERT_EQ(aus.size(), 3u);
  EXPECT_EQ(aus[0], au1);
  EXPECT_EQ(aus[1], au2);
  EXPECT_EQ(aus[2], au3);
}

// Real encoder output (tests/voip/vectors/x264_160x120_30f.h264, see SOURCE.md): 30
// pictures, IDR every 10, with x264's SEI. Split, packetized and reassembled, every
// access unit comes back as sent minus the SEI ahead of its first slice.
TEST(VoipH264, RealX264StreamRoundTrips) {
  std::ifstream in(WA_VOIP_VECTORS_DIR "/x264_160x120_30f.h264", std::ios::binary);
  const std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  const auto* bytes = reinterpret_cast<const uint8_t*>(raw.data());  // no char -> uint8_t conversion per byte
  const Bytes stream(bytes, bytes + raw.size());
  ASSERT_FALSE(stream.empty());
  AccessUnitSplitter s;
  auto aus = s.push(stream);
  for (auto& a : s.flush()) aus.push_back(std::move(a));
  ASSERT_EQ(aus.size(), 30u);
  int idrs = 0;
  H264Depacketizer d;
  uint16_t seq = 1;
  for (size_t i = 0; i < aus.size(); ++i) {
    idrs += auHasIdr(aus[i]);
    Bytes want;  // without the leading SEI
    bool sliceSeen = false;
    for (auto nal : splitAnnexB(aus[i])) {
      sliceSeen |= nalType(nal) >= 1 && nalType(nal) <= 5;
      if (nalType(nal) == kNalAud || (nalType(nal) == kNalSei && !sliceSeen)) continue;
      want.insert(want.end(), {0, 0, 0, 1});
      want.insert(want.end(), nal.begin(), nal.end());
    }
    Pushed got;
    feed(d, seq, static_cast<uint32_t>(i * 6000), packetizeAu(aus[i]), got);
    ASSERT_EQ(got.aus.size(), 1u) << i;
    EXPECT_EQ(got.aus[0].annexB, want) << i;
  }
  EXPECT_EQ(idrs, 3);
  EXPECT_TRUE(auHasIdr(aus[0]));
}
