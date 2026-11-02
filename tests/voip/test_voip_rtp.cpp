// RTP headers, ROC tracking and the WARP-protected media pipeline
// (tests/voip/vectors/rtp_kats.json, see SOURCE.md there).
#include <gtest/gtest.h>

#include <chrono>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "common.h"
#include "json.h"
#include "voip/rtp.h"

using namespace wa;
using namespace wa::voip;

namespace {

std::string readFile(const char* path) {
  std::ifstream in(path, std::ios::binary);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

std::string kat(std::string_view section, std::string_view key) {
  static const json::Doc doc = json::Doc::parse(readFile(WA_VOIP_VECTORS_DIR "/rtp_kats.json")).value();
  return json::getString(json::require(json::require(doc.root(), section).value(), key).value()).value();
}

const Bytes kCallKey = fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
constexpr const char* kSelf = "111111111111111:0@lid";
constexpr const char* kPeer = "222222222222222:0@lid";

}  // namespace

TEST(VoipRtp, SpeechHeaderMatchesKat) {
  const RtpHeader h{.marker = true,
                    .payloadType = 120,
                    .seq = 1,
                    .timestamp = 0,
                    .ssrc = 0x12345678,
                    .extProfile = kWhatsappExtProfile,
                    .extData = {}};
  EXPECT_EQ(toHex(encodeRtpHeader(h)), kat("rtp", "speechHeader16"));
}

TEST(VoipRtp, DtxHeaderMatchesKat) {
  const RtpHeader h{.marker = false,
                    .payloadType = 120,
                    .seq = 2,
                    .timestamp = 320,
                    .ssrc = 0x12345678,
                    .extProfile = kWhatsappExtProfile,
                    .extData = fromHex("30010000")};
  EXPECT_EQ(toHex(encodeRtpHeader(h)), kat("rtp", "dtxHeader20"));
}

TEST(VoipRtp, ParseRoundTripsAndMeasures) {
  const RtpHeader h{.marker = true,
                    .payloadType = 120,
                    .seq = 0x1234,
                    .timestamp = 0xdeadbeef,
                    .ssrc = 0x01020304,
                    .extProfile = kWhatsappExtProfile,
                    .extData = fromHex("30010000")};
  const Bytes wire = encodeRtpHeader(h);
  ASSERT_EQ(rtpHeaderLength(wire), 20u);
  const auto back = parseRtpHeader(wire);
  ASSERT_TRUE(back);
  EXPECT_EQ(back->marker, h.marker);
  EXPECT_EQ(back->payloadType, h.payloadType);
  EXPECT_EQ(back->seq, h.seq);
  EXPECT_EQ(back->timestamp, h.timestamp);
  EXPECT_EQ(back->ssrc, h.ssrc);
  EXPECT_EQ(back->extProfile, h.extProfile);
  EXPECT_EQ(back->extData, h.extData);
}

TEST(VoipRtp, MalformedHeadersRejected) {
  EXPECT_FALSE(rtpHeaderLength(fromHex("90")));
  EXPECT_FALSE(rtpHeaderLength(fromHex("50f800010000000012345678")));          // version 1
  EXPECT_FALSE(rtpHeaderLength(fromHex("92f800010000000012345678")));          // 2 CSRCs missing
  EXPECT_FALSE(rtpHeaderLength(fromHex("90f800010000000012345678debe0002")));  // 2 ext words missing
  EXPECT_FALSE(parseRtpHeader(fromHex("90f8000100000000123456")));
}

TEST(VoipRtp, StreamSequencesFromOneAndMarksFirstSpeech) {
  RtpStream s(0x12345678, 960);
  const Bytes dtx{0x10}, speech(40, 0x50);
  const RtpHeader a = s.next(dtx, false);
  EXPECT_EQ(a.seq, 1);
  EXPECT_EQ(a.timestamp, 0u);
  EXPECT_FALSE(a.marker);
  EXPECT_EQ(a.extData, fromHex("30010000"));  // DTX word
  const RtpHeader b = s.next(speech, false);
  EXPECT_EQ(b.seq, 2);
  EXPECT_EQ(b.timestamp, 960u);
  EXPECT_TRUE(b.marker);  // first speech frame
  EXPECT_TRUE(b.extData.empty());
  EXPECT_FALSE(s.next(speech, false).marker);
}

TEST(VoipRtp, ProtectUnprotectRoundTrip) {
  MediaPipeline a(kCallKey, kSelf, kPeer, 0x11111111, 960);
  MediaPipeline b(kCallKey, kPeer, kSelf, 0x22222222, 960);
  const Bytes payload(60, 0x55);
  const Bytes wire = a.protectAudio(payload);
  EXPECT_EQ(wire.size(), 16 + payload.size() + kWarpTagLen);
  const auto got = b.unprotect(wire);
  ASSERT_TRUE(got);
  EXPECT_EQ(got->second, payload);
  EXPECT_EQ(got->first.ssrc, 0x11111111u);
  EXPECT_FALSE(a.unprotect(wire)) << "our own receive keys are the peer's, not ours";
  EXPECT_EQ(a.stats().packetsSent, 1u);
  EXPECT_EQ(a.stats().octetsSent, payload.size());
}

TEST(VoipRtp, TamperedTagRejected) {
  MediaPipeline a(kCallKey, kSelf, kPeer, 0x11111111, 960);
  MediaPipeline b(kCallKey, kPeer, kSelf, 0x22222222, 960);
  Bytes wire = a.protectAudio(Bytes(60, 0x55));
  for (size_t i : {size_t{3}, size_t{20}, wire.size() - 1}) {
    Bytes bad = wire;
    bad[i] ^= 0x01;
    EXPECT_FALSE(b.unprotect(bad)) << "byte " << i;
  }
  EXPECT_FALSE(b.unprotect(Bytes(wire.begin(), wire.begin() + 18)));
  EXPECT_TRUE(b.unprotect(wire)) << "a rejected forgery must not disturb the receive state";
}

TEST(VoipRtp, RocSurvivesWrapAndReorder) {
  MediaPipeline a(kCallKey, kSelf, kPeer, 0x11111111, 960);
  MediaPipeline b(kCallKey, kPeer, kSelf, 0x22222222, 960);
  std::vector<std::pair<uint16_t, Bytes>> sent;
  for (uint16_t seq : {uint16_t{65533}, uint16_t{65534}, uint16_t{65535}, uint16_t{0}, uint16_t{1}}) {
    const RtpHeader h{.marker = false,
                      .payloadType = 120,
                      .seq = seq,
                      .timestamp = 960u * seq,
                      .ssrc = 0x11111111,
                      .extProfile = kWhatsappExtProfile,
                      .extData = {}};
    const Bytes payload(30, static_cast<uint8_t>(seq));
    sent.emplace_back(seq, a.protectRtp(h, payload));
  }
  // Arrival order 65534, 65535, 0, 65533 (late, from before the wrap), 1.
  for (size_t i : {size_t{1}, size_t{2}, size_t{3}, size_t{0}, size_t{4}}) {
    const auto got = b.unprotect(sent[i].second);
    ASSERT_TRUE(got) << "seq " << sent[i].first;
    EXPECT_EQ(got->second, Bytes(30, static_cast<uint8_t>(sent[i].first)));
  }
}

TEST(VoipRtp, RekeyRecvSwitchesToTheAnsweringDevice) {
  const std::string other = "222222222222222:7@lid";
  MediaPipeline a(kCallKey, kSelf, kPeer, 0x11111111, 960);
  MediaPipeline device7(kCallKey, other, kSelf, 0x33333333, 960);
  const Bytes wire = device7.protectAudio(Bytes(40, 0x77));
  EXPECT_FALSE(a.unprotect(wire));
  a.rekeyRecv(kCallKey, other);
  ASSERT_TRUE(a.unprotect(wire));
}

// Replay protection (libsrtp-style 64-packet window): an authenticated packet
// recorded off the relay path must not be accepted - and played - twice.
TEST(VoipRtp, ReplayedPacketRejected) {
  MediaPipeline a(kCallKey, kSelf, kPeer, 0x11111111, 960);
  MediaPipeline b(kCallKey, kPeer, kSelf, 0x22222222, 960);
  const Bytes first = a.protectAudio(Bytes(40, 0x01));
  const Bytes second = a.protectAudio(Bytes(40, 0x02));
  ASSERT_TRUE(b.unprotect(first));
  EXPECT_FALSE(b.unprotect(first));
  ASSERT_TRUE(b.unprotect(second));
  EXPECT_FALSE(b.unprotect(first));
  EXPECT_FALSE(b.unprotect(second));
}

TEST(VoipRtp, PacketsOlderThanTheWindowRejected) {
  MediaPipeline a(kCallKey, kSelf, kPeer, 0x11111111, 960);
  MediaPipeline b(kCallKey, kPeer, kSelf, 0x22222222, 960);
  std::vector<Bytes> sent;
  for (int i = 0; i < 100; ++i) sent.push_back(a.protectAudio(Bytes(40, static_cast<uint8_t>(i))));
  ASSERT_TRUE(b.unprotect(sent[99]));
  EXPECT_TRUE(b.unprotect(sent[50])) << "49 behind: inside the window, not seen yet";
  EXPECT_TRUE(b.unprotect(sent[36])) << "63 behind: the window's last slot";
  EXPECT_FALSE(b.unprotect(sent[35])) << "64 behind: outside the window";
  EXPECT_FALSE(b.unprotect(sent[0]));
}

TEST(VoipRtp, RekeyStartsAFreshReplayWindow) {
  const std::string other = "222222222222222:7@lid";
  MediaPipeline a(kCallKey, kSelf, kPeer, 0x11111111, 960);
  MediaPipeline peer(kCallKey, kPeer, kSelf, 0x22222222, 960);
  for (int i = 0; i < 80; ++i) ASSERT_TRUE(a.unprotect(peer.protectAudio(Bytes(40, 0x01))));
  a.rekeyRecv(kCallKey, other);
  MediaPipeline device7(kCallKey, other, kSelf, 0x33333333, 960);
  EXPECT_TRUE(a.unprotect(device7.protectAudio(Bytes(40, 0x77)))) << "seq 1 of a new device is not a replay";
}

// ---------------------------------------------------------------- video

TEST(VoipRtp, AndroidVideoHeaderMatchesKat) {
  const RtpHeader h{
      .marker = true,
      .payloadType = kPayloadTypeH264,
      .seq = 1,
      .timestamp = 0x0001bdc8,
      .ssrc = 0x49c5fb8c,
      .extProfile = kWhatsappExtProfile,
      .extData = encodeVideoExtension(
          {.mediaFrameInfo = 0x09, .initialBandwidth = 0, .shortOffset = 29, .transportSequence = 0x0c3f})};
  const std::string want = kat("rtp", "androidVideoHeader28");
  EXPECT_EQ(toHex(encodeRtpHeader(h)), want);
  const auto parsed = parseRtpHeader(fromHex(want));
  ASSERT_TRUE(parsed);
  const auto ext = parseVideoExtension(*parsed);
  ASSERT_TRUE(ext);
  EXPECT_EQ(ext->mediaFrameInfo, 0x09);
  EXPECT_EQ(ext->shortOffset, 29);
  EXPECT_EQ(ext->transportSequence, 0x0c3f);
  EXPECT_EQ(videoRotation(ext->mediaFrameInfo), 1);
  EXPECT_TRUE(ext->mediaFrameInfo & kVideoFrameInfoIdr);
  RtpHeader audio = *parsed;
  audio.extData = {0x30, 0x01, 0x00, 0x00};  // the DTX word: not a video extension
  EXPECT_FALSE(parseVideoExtension(audio));
}

TEST(VoipRtp, VideoStreamSequencing) {
  VideoRtpStream s(0xabcdef01);
  std::vector<RtpHeader> idr;
  for (int i = 0; i < 3; ++i) idr.push_back(s.next(i == 2, kVideoFrameInfoIdr, 6000));
  for (int i = 0; i < 3; ++i) {
    EXPECT_EQ(idr[i].payloadType, kPayloadTypeH264);
    EXPECT_EQ(idr[i].ssrc, 0xabcdef01u);
    EXPECT_EQ(idr[i].seq, i + 1);
    EXPECT_EQ(idr[i].timestamp, 0u);
    EXPECT_EQ(idr[i].marker, i == 2);
    EXPECT_EQ(parseVideoExtension(idr[i])->transportSequence, i);
    EXPECT_EQ(parseVideoExtension(idr[i])->mediaFrameInfo, kVideoFrameInfoIdr);
  }
  const RtpHeader delta = s.next(true, 0, 3000);
  EXPECT_EQ(delta.timestamp, 6000u);
  EXPECT_EQ(s.next(true, 0, 3000).timestamp, 9000u);
  EXPECT_EQ(videoStrideTicks(std::chrono::microseconds(66'667)), 6000u);
  EXPECT_EQ(videoStrideTicks(std::chrono::microseconds(0)), 6000u);  // unknown: 15 fps
  EXPECT_EQ(videoStrideTicks(std::chrono::microseconds(33'333)), 3000u);
}

TEST(VoipRtp, VideoRoundTripThroughPipeline) {
  MediaPipeline a(kCallKey, kSelf, kPeer, 0x11111111, 0), b(kCallKey, kPeer, kSelf, 0x22222222, 0);
  VideoRtpStream s(0x11111111);
  const Bytes payload{0x65, 1, 2, 3, 4, 5};
  const auto got = b.unprotect(a.protectRtp(s.next(true, kVideoFrameInfoIdr | 2, 6000), payload));
  ASSERT_TRUE(got);
  EXPECT_EQ(got->second, payload);
  EXPECT_EQ(got->first.payloadType, kPayloadTypeH264);
  EXPECT_EQ(videoRotation(parseVideoExtension(got->first)->mediaFrameInfo), 2);
}
