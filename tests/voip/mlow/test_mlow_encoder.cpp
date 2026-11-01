// The encoder: packets byte for byte against the Rust encoder (the harness) and its pinned
// golden digests, and the Rust encode.rs tests.
#include <gtest/gtest.h>

#include <cmath>
#include <memory>
#include <numbers>
#include <vector>

#include "fixtures.h"
#include "rust_ref.h"
#include "voip/mlow/decoder.h"
#include "voip/mlow/encoder.h"
#include "voip/mlow/math.h"
#include "voip/mlow/packet.h"

using namespace wa::voip::mlow;
using namespace wa::voip::mlow::test;

namespace {

using Bytes = std::vector<uint8_t>;
constexpr size_t kFrame = 960;

template <class T>
std::vector<Bytes> encodeAll(Encoder& enc, const std::vector<T>& pcm) {
  std::vector<Bytes> out;
  std::array<uint8_t, kMaxPacketBytes> buf{};
  for (size_t p = 0; p + kFrame <= pcm.size(); p += kFrame) {
    const auto n = enc.encode(std::span(pcm).subspan(p, kFrame), buf);
    EXPECT_TRUE(n.has_value());
    out.emplace_back(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n.value_or(0)));
  }
  return out;
}

// golden.rs synth_input: tone pairs, noise, tone + noise, silence, 24 packets.
std::vector<float> goldenInput() {
  constexpr float kPi = std::numbers::pi_v<float>;
  std::vector<float> out;
  uint32_t seed = 0x9e3779b9;
  for (size_t i = 0; i < 24 * kFrame; ++i) {
    const float t = static_cast<float>(i) / 16000.0f;
    seed = seed * 1664525u + 1013904223u;
    const float noise = static_cast<float>(seed >> 8) / 8388608.0f - 1.0f;
    float v = 0.0f;
    switch ((i / kFrame) % 4) {
      case 0: v = 0.30f * m::sinf(2.0f * kPi * 150.0f * t) + 0.10f * m::sinf(2.0f * kPi * 300.0f * t); break;
      case 1: v = 0.18f * noise; break;
      case 2: v = 0.25f * m::sinf(2.0f * kPi * 120.0f * t) + 0.05f * noise; break;
      default: break;
    }
    out.push_back(v);
  }
  return out;
}

uint64_t fnv1a(const Bytes& b) {
  uint64_t h = 0xcbf29ce484222325ull;
  for (const uint8_t x : b) h = (h ^ x) * 0x100000001b3ull;
  return h;
}

void expectSamePackets(const std::vector<Bytes>& got, const std::vector<std::optional<Bytes>>& want, const char* what) {
  ASSERT_EQ(got.size(), want.size()) << what;
  for (size_t i = 0; i < got.size(); ++i) {
    ASSERT_TRUE(want[i].has_value()) << what << " packet " << i;
    ASSERT_EQ(got[i], *want[i]) << what << " packet " << i << " (" << got[i].size() << " vs " << want[i]->size()
                                << " bytes)";
  }
}

}  // namespace

TEST(MlowDiff, EncoderMatchesRustOnSynthMic) {
  MLOW_NEED_FIXTURE("synth_mic.raw");
  auto ref = RustRef::start();
  if (!ref) GTEST_SKIP() << "built without BAILEYS_MLOW_RUST_REFERENCE";
  const auto pcm = fixtures::loadRawS16("synth_mic.raw");
  auto enc = std::make_unique<Encoder>();
  expectSamePackets(encodeAll(*enc, pcm), ref->encode(std::span<const int16_t>(pcm)), "synth_mic i16");
}

TEST(MlowDiff, EncoderMatchesRustOnGoldenInput) {
  auto ref = RustRef::start();
  if (!ref) GTEST_SKIP() << "built without BAILEYS_MLOW_RUST_REFERENCE";
  const auto pcm = goldenInput();
  auto enc = std::make_unique<Encoder>();
  expectSamePackets(encodeAll(*enc, pcm), ref->encode(std::span<const float>(pcm)), "golden f32");
}

// golden.rs golden_roundtrip_no_regression: the Rust build's pinned digests.
TEST(Mlow, GoldenRoundTripMatchesRustDigests) {
  const auto pcm = goldenInput();
  auto enc = std::make_unique<Encoder>();
  auto dec = std::make_unique<Decoder>();
  Bytes all, pcmBytes;
  std::vector<float> out(kMaxPacketSamples);
  for (const Bytes& p : encodeAll(*enc, pcm)) {
    all.insert(all.end(), p.begin(), p.end());
    const size_t n = dec->decode(p, out);
    for (size_t i = 0; i < n; ++i) {
      const auto s = static_cast<int16_t>(std::clamp(out[i] * 32767.0f, -32768.0f, 32767.0f));
      pcmBytes.push_back(static_cast<uint8_t>(s));
      pcmBytes.push_back(static_cast<uint8_t>(static_cast<uint16_t>(s) >> 8));
    }
    EXPECT_FALSE(dec->hadError());
  }
  EXPECT_EQ(pcmBytes.size(), 23040u * 2);
  EXPECT_EQ(fnv1a(all), 0x83defbfbb2b868b2ull);
  EXPECT_EQ(fnv1a(pcmBytes), 0x5f7aa0e3d0d95e7eull);
}

namespace {

std::vector<float> speechSilenceSpeech() {
  constexpr float kPi = std::numbers::pi_v<float>;
  uint32_t seed = 0x12345678;
  const auto tone = [&](size_t i) {
    const float t = static_cast<float>(i) / 16000.0f;
    return 0.25f * m::sinf(2.0f * kPi * 150.0f * t) + 0.05f * m::sinf(2.0f * kPi * 1700.0f * t);
  };
  std::vector<float> sig;
  for (size_t i = 0; i < 16000; ++i) sig.push_back(tone(i));
  for (int i = 0; i < 48000; ++i) {
    seed = seed * 1664525u + 1013904223u;
    sig.push_back(0.001f * (static_cast<float>(seed >> 8) / 8388608.0f - 1.0f));
  }
  for (size_t i = 0; i < 16000; ++i) sig.push_back(tone(i));
  return sig;
}

}  // namespace

TEST(Mlow, I16PathEqualsF32Path) {
  auto f = std::make_unique<Encoder>(), s = std::make_unique<Encoder>();
  std::array<uint8_t, kMaxPacketBytes> a{}, b{};
  for (size_t frame = 0; frame < 96; ++frame) {
    if (frame == 48) f->reset(), s->reset();
    std::vector<int16_t> pcm(kFrame);
    for (size_t i = 0; i < kFrame; ++i) pcm[i] = frame % 11 < 3 ? 0 : static_cast<int16_t>(frame * kFrame + i);
    std::vector<float> norm(kFrame);
    for (size_t i = 0; i < kFrame; ++i) norm[i] = static_cast<float>(pcm[i]) / 32768.0f;
    const auto na = f->encode(std::span<const float>(norm), a);
    // Alternating the input APIs keeps VAD and encoder state in step.
    const auto nb =
        frame % 2 == 0 ? s->encode(std::span<const int16_t>(pcm), b) : s->encode(std::span<const float>(norm), b);
    ASSERT_TRUE(na && nb);
    ASSERT_EQ(Bytes(a.begin(), a.begin() + static_cast<std::ptrdiff_t>(*na)),
              Bytes(b.begin(), b.begin() + static_cast<std::ptrdiff_t>(*nb)))
        << frame;
  }
  EXPECT_EQ(s->encode(std::span<const int16_t>(std::vector<int16_t>(959)), b).error(), Error::FrameLength);
  std::array<uint8_t, 10> tiny{};
  EXPECT_EQ(s->encode(std::span<const float>(std::vector<float>(960)), tiny).error(), Error::OutputTooSmall);
}

TEST(Mlow, EncodeIsDeterministicAndResetEqualsFresh) {
  const auto in = goldenInput();
  auto a = std::make_unique<Encoder>(), b = std::make_unique<Encoder>();
  const auto fresh = encodeAll(*a, in);
  EXPECT_EQ(encodeAll(*b, in), fresh);
  b->reset();
  EXPECT_EQ(encodeAll(*b, in), fresh);
}

TEST(Mlow, EncoderEmitsOnlyConfig0Tocs) {
  auto enc = std::make_unique<Encoder>();
  for (const Bytes& p : encodeAll(*enc, goldenInput())) {
    EXPECT_TRUE(p[0] == 0x50 || p[0] == 0x12 || p[0] == 0x10) << +p[0];
    const Toc t = parseToc(p[0]);
    EXPECT_TRUE(!t.sid && !t.lowRate && !t.stereo && !t.stdOpus);
    EXPECT_EQ(t.frameMs, 60);
  }
}

TEST(Mlow, SilenceIsCodedInactiveAndSpeechIsNot) {
  auto enc = std::make_unique<Encoder>();
  std::vector<uint8_t> tocs;
  for (const Bytes& p : encodeAll(*enc, speechSilenceSpeech())) tocs.push_back(p[0]);
  const auto run = [&](size_t from, uint8_t want) {
    size_t n = 0;
    while (from + n < tocs.size() && tocs[from + n] == want) ++n;
    return n;
  };
  EXPECT_GE(run(0, 0x50), 14u);
  EXPECT_GE(run(36, 0x10), 25u);
  const auto lastInactive = static_cast<size_t>(std::find(tocs.rbegin(), tocs.rend(), 0x10) - tocs.rbegin());
  EXPECT_GE(run(tocs.size() - lastInactive, 0x50), 14u);
  EXPECT_NE(std::find(tocs.begin(), tocs.end(), 0x12), tocs.end());
  auto z = std::make_unique<Encoder>();
  const auto zeros = encodeAll(*z, std::vector<float>(kFrame * 20, 0.0f));
  for (size_t i = 1; i < zeros.size(); ++i) EXPECT_EQ(zeros[i][0], 0x10) << i;
}

TEST(Mlow, InactiveFramesDecodeWithoutDesync) {
  auto enc = std::make_unique<Encoder>();
  auto dec = std::make_unique<Decoder>();
  const auto frames = encodeAll(*enc, speechSilenceSpeech());
  std::vector<float> out(kMaxPacketSamples), levels;
  unsigned decoded = 0, concealed = 0, offPoint = 0;
  for (const Bytes& f : frames) {
    const size_t n = dec->decode(f, out);
    const FrameReport r = dec->takeFrameReport();
    decoded += r.decoded, concealed += r.concealed, offPoint += r.offPoint;
    ASSERT_EQ(n, kFrame);
    float e = 0.0f;
    for (size_t i = 0; i < n; ++i) e += out[i] * out[i];
    levels.push_back(20.0f * std::log10(std::sqrt(e / static_cast<float>(n)) + 1e-12f));
  }
  EXPECT_EQ(concealed + offPoint, 0u);
  EXPECT_EQ(decoded, frames.size() * 3);
  EXPECT_GT(levels[8], -25.0f);
  EXPECT_GT(levels[75], -25.0f);
  EXPECT_LT(std::fabs(levels[75] - levels[8]), 6.0f);
  EXPECT_LT(levels[40], levels[8] - 20.0f);
}

// decoder.rs: two 60 ms blocks in one envelope (how the shipped client sends 120 ms).
TEST(Mlow, MultiframeEnvelopeDecodesInsteadOfComfortNoise) {
  auto enc = std::make_unique<Encoder>();
  std::vector<float> tone(kFrame);
  for (size_t i = 0; i < kFrame; ++i) tone[i] = 0.3f * m::sinf(static_cast<float>(i) * 0.05f);
  const auto first = encodeAll(*enc, tone)[0];
  const auto second = encodeAll(*enc, tone)[0];
  ASSERT_LT(first.size(), 252u);
  Bytes env = {static_cast<uint8_t>(0x82 | (first[0] & 0x39)), 0x02, static_cast<uint8_t>(first.size())};
  env.insert(env.end(), first.begin(), first.end());
  env.insert(env.end(), second.begin(), second.end());
  EXPECT_TRUE(parseToc(env[0]).sid);
  auto dec = std::make_unique<Decoder>();
  std::vector<float> out(kMaxPacketSamples);
  const size_t n = dec->decode(env, out);
  const FrameReport r = dec->takeFrameReport();
  EXPECT_EQ(r.decoded, 6);
  EXPECT_EQ(r.inactiveOrSid, 0);
  EXPECT_EQ(n, 2 * kFrame);
  EXPECT_EQ(dec->lastPacketSamps(), 2 * kFrame);
  float e = 0.0f;
  for (size_t i = 0; i < n; ++i) e += out[i] * out[i];
  EXPECT_GT(e, 0.0f);
}

TEST(Mlow, EncodeRoundTripsATone) {
  auto enc = std::make_unique<Encoder>();
  auto dec = std::make_unique<Decoder>();
  std::vector<float> out(kMaxPacketSamples);
  double best = 0;
  for (size_t f = 0; f < 8; ++f) {
    std::vector<float> pcm(kFrame);
    for (size_t i = 0; i < kFrame; ++i)
      pcm[i] = static_cast<float>(
          0.5 * std::sin(2.0 * std::numbers::pi * 550.0 * static_cast<double>(f * kFrame + i) / 16000.0));
    std::array<uint8_t, kMaxPacketBytes> pkt{};
    const auto n = enc->encode(std::span<const float>(pcm), pkt);
    ASSERT_TRUE(n);
    EXPECT_EQ(pkt[0], 0x50);
    dec->decode(std::span(pkt).first(*n), out);
    double sxy = 0, sxx = 0, syy = 0, ma = 0, mb = 0;
    constexpr size_t d = kTotPostfiltDelay, len = kFrame - d;
    for (size_t i = 0; i < len; ++i) ma += pcm[i], mb += out[i + d];
    ma /= len, mb /= len;
    for (size_t i = 0; i < len; ++i) {
      const double x = pcm[i] - ma, y = out[i + d] - mb;
      sxy += x * y, sxx += x * x, syy += y * y;
    }
    best = std::max(best, sxy / std::sqrt(sxx * syy));
  }
  EXPECT_GT(best, 0.7);
}
