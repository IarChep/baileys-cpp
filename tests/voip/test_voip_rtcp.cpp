// RTCP reports and SRTCP (tests/voip/vectors/rtp_kats.json, see SOURCE.md there).
#include <gtest/gtest.h>

#include <fstream>
#include <sstream>
#include <string>

#include "common.h"
#include "json.h"
#include "voip/rtcp.h"

using namespace wa;
using namespace wa::voip;

namespace {

yyjson_val* rtcpKat(std::string_view key) {
  static const json::Doc doc = json::Doc::parse([] {
    std::ifstream in(WA_VOIP_VECTORS_DIR "/rtp_kats.json", std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
  }()).value();
  return json::require(json::require(doc.root(), "rtcp").value(), key).value();
}

template <size_t N>
std::string hex(const std::array<uint8_t, N>& a) {
  return toHex(Bytes(a.begin(), a.end()));
}

constexpr uint32_t kLocal = 0x12345678;

}  // namespace

TEST(VoipRtcp, Compact208And209MatchKat) {
  const auto remote = static_cast<uint32_t>(json::getInt(rtcpKat("remoteSsrc")).value());
  EXPECT_EQ(hex(buildCompactRtcp208(kLocal, remote)), json::getString(rtcpKat("compact208")).value());
  EXPECT_EQ(hex(buildCompactRtcp209(kLocal)), json::getString(rtcpKat("compact209")).value());
}

TEST(VoipRtcp, SenderReportMatchesKat) {
  yyjson_val* st = rtcpKat("stats");
  const SenderStats stats{.packetsSent = static_cast<uint32_t>(json::getInt(json::require(st, "packetsSent").value()).value()),
                          .octetsSent = static_cast<uint32_t>(json::getInt(json::require(st, "octetsSent").value()).value()),
                          .rtpTimestamp = static_cast<uint32_t>(json::getInt(json::require(st, "rtpTimestamp").value()).value())};
  const auto nowMs = static_cast<uint64_t>(json::getInt(rtcpKat("nowMs")).value());
  const auto sr = buildSenderReport(kLocal, stats, nowMs);
  EXPECT_EQ(hex(sr), json::getString(rtcpKat("senderReport")).value());
  const auto timing = parseSenderReportTiming(sr);
  ASSERT_TRUE(timing);
  EXPECT_EQ(timing->senderSsrc, kLocal);
  EXPECT_EQ(timing->ntpSeconds, 0xea111800u);
}

TEST(VoipRtcp, CompoundSenderReportLayout) {
  const auto cname = buildWhatsappCname({1, 2, 3, 4, 5, 6, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45});
  EXPECT_EQ(std::string(cname.begin(), cname.end()), "abcde@pjf01234.org");
  const Bytes plain = buildSenderReportWithSdes(kLocal, {}, 0, cname, nullptr, false);
  ASSERT_EQ(plain.size(), 28u + 32u);
  EXPECT_EQ(plain[0], 0x80);  // RC 0
  EXPECT_EQ(plain[28], 0x81);
  EXPECT_EQ(plain[29], 202);  // SDES

  const ReceptionReport rr{.ssrc = 0xaabbccdd, .fractionLost = 25, .cumulativeLost = -2};
  const Bytes withRr = buildSenderReportWithSdes(kLocal, {}, 0, cname, &rr, true);
  ASSERT_EQ(withRr.size(), 28u + 24u + 24u + 32u);
  EXPECT_EQ(withRr[0], 0x91);  // RC 1 + WhatsApp profile bit
  EXPECT_EQ(withRr[3], (28 + 24 + 24) / 4 - 1);
  EXPECT_EQ(toHex(Bytes(withRr.begin() + 28, withRr.begin() + 36)), "aabbccdd19fffffe");  // 24-bit two's complement
  EXPECT_EQ(withRr[76], 0x91);
}

TEST(VoipRtcp, SrtcpRoundTripAndForgery) {
  SrtpKeys keys{};
  keys.cipherKey.fill(0x01);
  keys.salt.fill(0x02);
  keys.authKey.fill(0x03);
  const auto pli = buildPli(kLocal, 0x01020304, true);
  const Bytes plain(pli.begin(), pli.end());
  const Bytes wire = protectSrtcp(keys, kLocal, 0x10005, plain);
  ASSERT_EQ(wire.size(), plain.size() + kSrtcpTrailerLen);
  EXPECT_EQ(toHex(Bytes(wire.begin(), wire.begin() + 8)), toHex(Bytes(plain.begin(), plain.begin() + 8)));
  EXPECT_NE(Bytes(wire.begin() + 8, wire.begin() + 12), Bytes(plain.begin() + 8, plain.end()));  // body encrypted
  EXPECT_EQ(toHex(Bytes(wire.end() - 14, wire.end() - 10)), "80010005");                         // E bit + index
  const auto back = unprotectSrtcp(keys, kLocal, wire);
  ASSERT_TRUE(back);
  EXPECT_EQ(back->first, plain);
  EXPECT_EQ(back->second, 0x10005u);
  for (size_t i : {size_t{0}, size_t{9}, wire.size() - 11, wire.size() - 1}) {
    Bytes bad = wire;
    bad[i] ^= 0x40;
    EXPECT_FALSE(unprotectSrtcp(keys, kLocal, bad)) << "byte " << i;
  }
  EXPECT_FALSE(unprotectSrtcp(keys, kLocal, Bytes(wire.begin(), wire.begin() + 21)));
}

TEST(VoipRtcp, PliRequestsKeyframe) {
  const auto pli = buildPli(kLocal, 0xcafe0001, false);
  const Bytes plain(pli.begin(), pli.end());
  EXPECT_TRUE(requestsKeyframe(plain, 0xcafe0001));
  EXPECT_FALSE(requestsKeyframe(plain, 0xcafe0002));
  const auto withProfile = buildPli(kLocal, 0xcafe0001, true);
  EXPECT_TRUE(requestsKeyframe(Bytes(withProfile.begin(), withProfile.end()), 0xcafe0001));
  // FIR (fmt 4) naming the SSRC in its FCI.
  // header, sender SSRC, media SSRC 0, FCI {SSRC 1, seq 7}
  const Bytes fir = fromHex("84ce00041234567800000000000000010700000000");
  EXPECT_TRUE(requestsKeyframe(Bytes(fir.begin(), fir.begin() + 20), 0x00000001));
  EXPECT_FALSE(requestsKeyframe(Bytes(fir.begin(), fir.begin() + 20), 0x00000002));
  EXPECT_FALSE(requestsKeyframe(fromHex("81ce"), 1));  // truncated
}

TEST(VoipRtcp, ReceptionStatsLossJitterAndDlsr) {
  ReceptionStats rs;
  EXPECT_FALSE(rs.report(0));
  for (uint16_t seq = 1; seq <= 10; ++seq)
    if (seq != 5) rs.observe(0x55, seq, 960u * seq, 1000 + 60u * seq, 16000);
  rs.observeSenderReport(0x55, 0x00010002, 0x00030000, 2000);
  const auto r = rs.report(2500);
  ASSERT_TRUE(r);
  EXPECT_EQ(r->ssrc, 0x55u);
  EXPECT_EQ(r->fractionLost, 1 * 256 / 10);
  EXPECT_EQ(r->cumulativeLost, 1);
  EXPECT_EQ(r->extendedHighestSequence, 10u);
  EXPECT_EQ(r->jitter, 0u);  // packets arrive exactly on their timestamps
  EXPECT_EQ(r->lastSenderReport, 0x00020003u);
  EXPECT_EQ(r->delaySinceLastSenderReport, 500u * 65536 / 1000);
  EXPECT_EQ(rs.report(2600)->fractionLost, 0) << "interval loss resets each report";
}

TEST(VoipRtcp, ReceptionStatsCountSequenceCycles) {
  ReceptionStats rs;
  rs.observe(0x55, 65534, 0, 0, 16000);
  rs.observe(0x55, 65535, 960, 60, 16000);
  rs.observe(0x55, 0, 1920, 120, 16000);
  rs.observe(0x55, 1, 2880, 180, 16000);
  const auto r = rs.report(200);
  ASSERT_TRUE(r);
  EXPECT_EQ(r->extendedHighestSequence, 0x10001u);
  EXPECT_EQ(r->cumulativeLost, 0);
}
