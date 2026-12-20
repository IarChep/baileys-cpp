// Audio codec layer: negotiation, the inbound codec probe and the RFC 6716 header reader
// (ports of whatsapp-rust codec_probe.rs / opus_packet.rs tests @ 0d1373a8), codec round trips.
#include <gtest/gtest.h>
#include <cmath>
#include <cstdint>
#include <numbers>
#include <vector>
#include "voip/codec.h"

using namespace wa::voip;

namespace {

std::vector<uint8_t> packet(uint8_t toc, size_t len, unsigned mod = 251) {
  std::vector<uint8_t> p{toc};
  for (size_t i = 0; i < len; ++i) p.push_back(static_cast<uint8_t>(i % mod));
  return p;
}
std::vector<uint8_t> concat(std::initializer_list<uint8_t> head, size_t len) {
  std::vector<uint8_t> p(head);
  for (size_t i = 0; i < len; ++i) p.push_back(static_cast<uint8_t>(i));
  return p;
}
// A real WhatsApp Desktop payload shape: Opus SILK wideband, 60 ms, code 0.
std::vector<uint8_t> silkWb60ms(size_t len) { return packet(0x58, len); }

std::optional<AudioCodec> observe(InboundCodecProbe& p, std::span<const uint8_t> payload, AudioCodec active,
                                  std::optional<uint32_t> span) {
  return p.observe(payload, active, span, 16000, 960);
}

}  // namespace

TEST(VoipCodec, MutualAndGate) {
  EXPECT_EQ(negotiate(AudioCodecPolicy::Auto, CapabilityBit::Set), AudioCodec::Mlow);
  EXPECT_EQ(negotiate(AudioCodecPolicy::Auto, CapabilityBit::Clear), AudioCodec::Opus);
  EXPECT_EQ(negotiate(AudioCodecPolicy::Auto, CapabilityBit::Unknown), AudioCodec::Mlow);
  for (auto bit : {CapabilityBit::Set, CapabilityBit::Clear, CapabilityBit::Unknown})
    EXPECT_EQ(negotiate(AudioCodecPolicy::OpusOnly, bit), AudioCodec::Opus);
}

TEST(VoipCodec, ProbePromotesDesktopOpus) {
  InboundCodecProbe probe;
  auto p = silkWb60ms(80);
  for (int i = 1; i <= 40; ++i) {
    auto r = observe(probe, p, AudioCodec::Mlow, 960);
    EXPECT_EQ(r.has_value(), i == 3) << i;
  }
}

TEST(VoipCodec, ProbeNeverPromotesMlowAt20ms) {
  InboundCodecProbe probe;
  for (size_t len = 1; len < 200; ++len)
    for (uint8_t toc : {0x08, 0x48, 0x58}) EXPECT_FALSE(observe(probe, packet(toc, len), AudioCodec::Mlow, 320));
}

// --- codec_probe.rs tests ---

TEST(VoipCodecProbe, ThreeAgreeingPacketsPromoteToOpus) {
  InboundCodecProbe probe;
  auto p = silkWb60ms(80);
  EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, 960), std::nullopt);
  EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, 960), std::nullopt);
  EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, 960), AudioCodec::Opus);
}

TEST(VoipCodecProbe, APacketWithNoCadenceOfItsOwnNeitherAgreesNorResets) {
  InboundCodecProbe probe;
  auto p = silkWb60ms(80);
  EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, 960), std::nullopt);
  for (int i = 0; i < 3; ++i) EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, std::nullopt), std::nullopt);
  EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, 960), std::nullopt);
  EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, 960), AudioCodec::Opus);
}

TEST(VoipCodecProbe, TheDecisionIsTakenOnce) {
  InboundCodecProbe probe;
  auto p = silkWb60ms(80);
  for (int i = 0; i < 3; ++i) (void)observe(probe, p, AudioCodec::Mlow, 960);
  EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, 960), std::nullopt) << "already decided";
}

TEST(VoipCodecProbe, AValidOpusHeaderThatContradictsTheTimestampsPromotesNothing) {
  InboundCodecProbe probe;
  auto p = silkWb60ms(80);
  for (int i = 0; i < 10; ++i) EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, 1920), std::nullopt);
}

TEST(VoipCodecProbe, ASingleDisagreementResetsTheStreak) {
  InboundCodecProbe probe;
  auto good = silkWb60ms(80);
  (void)observe(probe, good, AudioCodec::Mlow, 960);
  (void)observe(probe, good, AudioCodec::Mlow, 960);
  EXPECT_EQ(observe(probe, {}, AudioCodec::Mlow, 960), std::nullopt);
  EXPECT_EQ(observe(probe, good, AudioCodec::Mlow, 960), std::nullopt);
  EXPECT_EQ(observe(probe, good, AudioCodec::Mlow, 960), std::nullopt);
  EXPECT_EQ(observe(probe, good, AudioCodec::Mlow, 960), AudioCodec::Opus);
}

TEST(VoipCodecProbe, WithoutATimestampStepTheProbeAbstains) {
  InboundCodecProbe probe;
  auto p = silkWb60ms(80);
  for (int i = 0; i < 10; ++i) EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, std::nullopt), std::nullopt);
}

TEST(VoipCodecProbe, ACallAlreadyOnOpusIsLeftAlone) {
  InboundCodecProbe probe;
  auto p = silkWb60ms(80);
  for (int i = 0; i < 10; ++i) EXPECT_EQ(observe(probe, p, AudioCodec::Opus, 960), std::nullopt);
}

TEST(VoipCodecProbe, AStreamRestartClearsTheStreakButNotTheDecision) {
  InboundCodecProbe probe;
  auto p = silkWb60ms(80);
  (void)observe(probe, p, AudioCodec::Mlow, 960);
  (void)observe(probe, p, AudioCodec::Mlow, 960);
  probe.streamRestarted();
  EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, 960), std::nullopt) << "the streak restarted";
  (void)observe(probe, p, AudioCodec::Mlow, 960);
  EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, 960), AudioCodec::Opus);
  probe.streamRestarted();
  EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, 960), std::nullopt) << "a restart must not reopen the decision";
}

TEST(VoipCodecProbe, AGenuineMlowStreamAtACollidingDurationIsNeverPromoted) {
  const std::pair<uint8_t, uint32_t> cases[] = {{0x00, 160}, {0x08, 320}, {0x40, 160}, {0x48, 320}};
  for (auto [toc, span] : cases) {
    InboundCodecProbe probe;
    for (size_t len = 1; len < 120; ++len)
      EXPECT_EQ(observe(probe, packet(toc, len), AudioCodec::Mlow, span), std::nullopt) << int(toc);
  }
}

TEST(VoipCodecProbe, ACadenceOtherThanTheNegotiatedStepPromotesNothing) {
  InboundCodecProbe probe;
  auto p = concat({0x48}, 40);
  for (int i = 0; i < 10; ++i) EXPECT_EQ(observe(probe, p, AudioCodec::Mlow, 320), std::nullopt);
}

TEST(VoipCodecProbe, NoCurrentlyDecodableMlowPacketCanPromoteASixtyMillisecondStream) {
  for (uint8_t toc : {0x10, 0x11, 0x12, 0x13, 0x50, 0x51, 0x52, 0x53}) {
    InboundCodecProbe probe;
    for (size_t len = 1; len < 200; ++len)
      EXPECT_EQ(observe(probe, packet(toc, len), AudioCodec::Mlow, 960), std::nullopt) << int(toc) << " " << len;
  }
}

// --- opus_packet.rs tests ---

TEST(OpusPacket, TheTocBehindTheBugReadsAsSilkWidebandSixtyMilliseconds) {
  auto shape = opusPacketShape(concat({0x58}, 80));
  ASSERT_TRUE(shape);
  EXPECT_EQ(shape->mode, OpusMode::Silk);
  EXPECT_EQ(shape->bandwidth, OpusBandwidth::Wide);
  EXPECT_FALSE(shape->stereo);
  EXPECT_EQ(shape->frames, 1);
  EXPECT_EQ(shape->frameDurationUs, 60000u);
  EXPECT_EQ(shape->totalSamples(16000), 960u);
}

TEST(OpusPacket, NoPacketTheMlowDecoderAcceptsCanBeMistakenForA960SampleOpusPacket) {
  for (uint8_t toc : {0x10, 0x11, 0x12, 0x13, 0x50, 0x51, 0x52, 0x53})
    for (size_t len = 1; len < 400; ++len)
      if (auto shape = opusPacketShape(packet(toc, len))) {
        EXPECT_NE(shape->totalSamples(16000), 960u);
      }
}

TEST(OpusPacket, CodeOneRequiresAnEvenBody) {
  EXPECT_FALSE(opusPacketShape(concat({0x59}, 7)));
  auto shape = opusPacketShape(concat({0x59}, 8));
  ASSERT_TRUE(shape);
  EXPECT_EQ(shape->frames, 2);
  EXPECT_EQ(shape->totalSamples(16000), 1920u);
}

TEST(OpusPacket, APacketLongerThanTheRfcCeilingIsRejected) {
  EXPECT_FALSE(opusPacketShape(concat({0x5b, 0x03}, 30)));
}

TEST(OpusPacket, ACodeThreeFrameCountMustBeWithinRange) {
  for (uint8_t count : {0, 49, 63}) EXPECT_FALSE(opusPacketShape(concat({0x0b, count}, 30))) << int(count);
  auto shape = opusPacketShape(concat({0x0b, 0x06}, 30));
  ASSERT_TRUE(shape);
  EXPECT_EQ(shape->frames, 6);
}

TEST(OpusPacket, ATruncatedCodeTwoLengthIsRejected) {
  const uint8_t p[] = {0x5a, 200, 1, 2};
  EXPECT_FALSE(opusPacketShape(p));
  auto shape = opusPacketShape(concat({0x5a, 3}, 8));
  ASSERT_TRUE(shape);
  EXPECT_EQ(shape->frames, 2);
}

TEST(OpusPacket, ATwoByteCodeTwoLengthNeedsBothBytes) {
  const uint8_t p[] = {0x5a, 252};
  EXPECT_FALSE(opusPacketShape(p));
}

TEST(OpusPacket, PaddingThatOverrunsThePacketIsRejected) {
  const uint8_t p[] = {0x0b, 0x41, 200, 1, 2};
  EXPECT_FALSE(opusPacketShape(p));
}

TEST(OpusPacket, APaddingRunAccumulatesRatherThanBeingCheckedByteByByte) {
  EXPECT_FALSE(opusPacketShape(concat({0x0b, 0x43, 255, 255, 255, 3}, 300)));
}

TEST(OpusPacket, AConstantBitratePacketWhoseBodyDoesNotDivideIsRejected) {
  EXPECT_FALSE(opusPacketShape(concat({0x0b, 0x03}, 10)));
  auto cbr = opusPacketShape(concat({0x0b, 0x03}, 9));
  ASSERT_TRUE(cbr);
  EXPECT_EQ(cbr->frames, 3);
  auto vbr = opusPacketShape(concat({0x0b, 0x83}, 10));
  ASSERT_TRUE(vbr);
  EXPECT_EQ(vbr->frames, 3);
}

TEST(OpusPacket, AVariableBitratePacketWhoseFramesAreNotThereIsRejected) {
  const uint8_t bare[] = {0x4b, 0x83};
  EXPECT_FALSE(opusPacketShape(bare));
  EXPECT_FALSE(opusPacketShape(concat({0x4b, 0x83, 200, 200}, 100)));
  auto shape = opusPacketShape(concat({0x4b, 0x83, 200, 200}, 450));
  ASSERT_TRUE(shape);
  EXPECT_EQ(shape->frames, 3);
  const uint8_t runOff[] = {0x4b, 0x82, 252};
  EXPECT_FALSE(opusPacketShape(runOff));
}

TEST(OpusPacket, AnEmptyPayloadHasNoShape) { EXPECT_FALSE(opusPacketShape({})); }

TEST(OpusPacket, ADurationTheClockCannotExpressYieldsNoSampleCount) {
  OpusPacketShape shape{OpusMode::Celt, OpusBandwidth::Full, false, 1, 2500};
  EXPECT_EQ(shape.totalSamples(8000), 20u);
  EXPECT_EQ(shape.totalSamples(300), std::nullopt);
}

TEST(OpusPacket, EveryTocByteEitherParsesOrIsRefusedWithoutPanicking) {
  for (int toc = 0; toc <= 255; ++toc)
    for (size_t len = 0; len < 12; ++len)
      if (auto shape = opusPacketShape(packet(static_cast<uint8_t>(toc), len, 256))) {
        EXPECT_GE(shape->frames, 1);
        EXPECT_LE(shape->frames, 48);
        EXPECT_LE(shape->frameDurationUs * shape->frames, 120000u);
      }
}

// --- codecs ---

namespace {

std::vector<int16_t> tone(size_t n) {
  std::vector<int16_t> pcm(n);
  for (size_t i = 0; i < n; ++i)
    pcm[i] = static_cast<int16_t>(8000 * std::sin(2 * std::numbers::pi * 440 * double(i) / kAudioSampleRate));
  return pcm;
}

// Encode/decode `frames` 60 ms frames of a 440 Hz tone; the best normalized correlation over
// the codec's delay.
double roundTripCorrelation(AudioCodec codec, int frames) {
  auto enc = makeAudioEncoder(codec);
  auto dec = makeAudioDecoder(codec);
  if (!enc || !dec) return -1;
  auto in = tone(size_t(frames) * kAudioFrameSamples);
  std::vector<int16_t> out;
  std::vector<uint8_t> payload(kMaxAudioPayload);
  std::vector<int16_t> pcm(kMaxAudioPacketSamples);
  for (int f = 0; f < frames; ++f) {
    size_t n = enc->encode(std::span(in).subspan(size_t(f) * kAudioFrameSamples, kAudioFrameSamples), payload);
    EXPECT_GT(n, 0u);
    size_t got = dec->decode(std::span(payload).first(n), pcm);
    EXPECT_EQ(got, size_t(kAudioFrameSamples));
    out.insert(out.end(), pcm.begin(), pcm.begin() + ptrdiff_t(got));
  }
  // Skip the first two frames (warm-up), search the delay.
  double best = -1;
  const size_t from = 2 * kAudioFrameSamples, len = in.size() - from - kAudioFrameSamples;
  for (size_t lag = 0; lag < kAudioFrameSamples; ++lag) {
    double xy = 0, xx = 0, yy = 0;
    for (size_t i = 0; i < len; ++i) {
      double x = in[from + i], y = out[from + i + lag];
      xy += x * y, xx += x * x, yy += y * y;
    }
    if (xx > 0 && yy > 0) best = std::max(best, xy / std::sqrt(xx * yy));
  }
  return best;
}

}  // namespace

TEST(VoipCodec, OpusRoundTrip) {
#ifndef BAILEYS_HAS_OPUS
  GTEST_SKIP() << "built without libopus";
#endif
  EXPECT_GE(roundTripCorrelation(AudioCodec::Opus, 20), 0.9);
}

TEST(VoipCodec, MlowRoundTrip) { EXPECT_GE(roundTripCorrelation(AudioCodec::Mlow, 20), 0.9); }

TEST(VoipCodec, LostPacketsAreConcealed) {
  for (auto codec : {AudioCodec::Mlow, AudioCodec::Opus}) {
    auto dec = makeAudioDecoder(codec);
    if (!dec) continue;
    std::vector<int16_t> pcm(kMaxAudioPacketSamples);
    EXPECT_EQ(dec->decode({}, pcm), size_t(kAudioFrameSamples));
    const uint8_t garbage[] = {0xff, 0xff, 0xff};
    EXPECT_GT(dec->decode(garbage, pcm), 0u);  // concealed, never silence-by-omission
  }
}

TEST(VoipCodec, EncoderRejectsWrongFrameLength) {
  for (auto codec : {AudioCodec::Mlow, AudioCodec::Opus}) {
    auto enc = makeAudioEncoder(codec);
    if (!enc) continue;
    std::vector<int16_t> pcm(320);
    std::vector<uint8_t> out(kMaxAudioPayload);
    EXPECT_EQ(enc->encode(pcm, out), 0u);
  }
}
