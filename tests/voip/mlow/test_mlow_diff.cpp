// Differential tests against the Rust codec (the harness): seeded inputs the fixtures do not
// cover, every packet and every sample compared bit for bit. MLOW_FULL=1 runs the plan's sizes
// (1 000 encoder inputs, 100 000 garbage payloads); the default is a slice of each.
#include <gtest/gtest.h>

#include <bit>
#include <cmath>
#include <cstdlib>
#include <limits>
#include <memory>
#include <numbers>
#include <vector>

#include "rust_ref.h"
#include "voip/mlow/decoder.h"
#include "voip/mlow/encoder.h"

using namespace wa::voip::mlow;
using namespace wa::voip::mlow::test;

namespace {

using Bytes = std::vector<uint8_t>;
constexpr size_t kFrame = 960;

bool full() { return std::getenv("MLOW_FULL") != nullptr; }

struct Rng {
  uint64_t s;
  uint64_t next() {
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    return s;
  }
  double unit() { return static_cast<double>(next() >> 11) * 0x1p-53; }  // [0, 1)
  int below(int n) { return static_cast<int>(next() % static_cast<uint64_t>(n)); }
};

// Speech-like archetypes (synth_mic's recipe with random parameters), noise, tones, sweeps.
std::vector<float> speechLike(Rng& r, size_t frames) {
  std::vector<float> out;
  double phase = 0;
  while (out.size() < frames * kFrame) {
    const size_t seg = kFrame * static_cast<size_t>(1 + r.below(6));
    const int kind = r.below(6);
    const double f0 = 80.0 + 220.0 * r.unit(), amp = 0.02 + 0.6 * r.unit(), noise = 0.05 * r.unit();
    double pink = 0;
    for (size_t i = 0; i < seg; ++i) {
      const double w = 2.0 * r.unit() - 1.0;
      double s = 0;
      switch (kind) {
        case 0:  // voiced: five tilted harmonics with a formant bump
          for (int k = 1; k <= 5; ++k) {
            const double fk = k * f0;
            s += (1.0 / std::pow(k, 1.3)) * (0.6 + 0.5 * std::exp(-std::pow((fk - 700.0) / 600.0, 2))) *
                 std::cos(2.0 * std::numbers::pi * fk * static_cast<double>(out.size() + i) / 16000.0);
          }
          s = amp * s / 2.0 + noise * w;
          break;
        case 1: s = amp * w; break;  // white
        case 2:                      // pink-ish
          pink = 0.98 * pink + 0.2 * w;
          s = amp * pink;
          break;
        case 3:  // sweep
          phase +=
              2.0 * std::numbers::pi * (100.0 + 3000.0 * static_cast<double>(i) / static_cast<double>(seg)) / 16000.0;
          s = amp * std::sin(phase);
          break;
        case 4: s = 0; break;  // silence
        default: s = amp * std::sin(2.0 * std::numbers::pi * f0 * static_cast<double>(i) / 16000.0) + noise * w; break;
      }
      out.push_back(static_cast<float>(s));
    }
  }
  out.resize(frames * kFrame);
  return out;
}

template <class T>
std::vector<Bytes> encodeOurs(Encoder& enc, const std::vector<T>& pcm) {
  std::vector<Bytes> out;
  std::array<uint8_t, kMaxPacketBytes> buf{};
  for (size_t p = 0; p + kFrame <= pcm.size(); p += kFrame) {
    const auto n = enc.encode(std::span(pcm).subspan(p, kFrame), buf);
    out.push_back(n ? Bytes(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(*n)) : Bytes{0xff});
  }
  return out;
}

template <class T>
void expectSameEncode(RustRef& ref, const std::vector<T>& pcm, const std::string& what) {
  auto enc = std::make_unique<Encoder>();
  ref.reset();
  const auto ours = encodeOurs(*enc, pcm);
  const auto theirs = ref.encode(std::span<const T>(pcm));
  ASSERT_EQ(ours.size(), theirs.size()) << what;
  for (size_t i = 0; i < ours.size(); ++i) {
    ASSERT_TRUE(theirs[i].has_value()) << what << " frame " << i << ": Rust refused it";
    ASSERT_EQ(ours[i], *theirs[i]) << what << " frame " << i;
  }
}

// Decodes payloads in both, in one stream; returns the number of Rust panics (both decoders are
// then reset, so the comparison continues from a common fresh state).
int expectSameDecode(RustRef& ref, int redundancy, const std::vector<Bytes>& payloads, const std::string& what) {
  auto dec = std::make_unique<Decoder>();
  dec->setRedundancy(redundancy);
  ref.reset();
  const auto theirs = ref.decode(redundancy, payloads);
  std::vector<float> out(kMaxPacketSamples);
  int panics = 0;
  for (size_t i = 0; i < payloads.size(); ++i) {
    const size_t n = dec->decode(payloads[i], out);
    const FrameReport r = dec->takeFrameReport();
    if (theirs[i].panicked) {
      ++panics;
      dec->reset();  // Rust replaced its decoder
      continue;
    }
    EXPECT_EQ(n, theirs[i].pcm.size()) << what << " payload " << i;
    if (n != theirs[i].pcm.size()) return panics;
    for (size_t k = 0; k < n; ++k)
      if (std::bit_cast<uint32_t>(out[k]) != std::bit_cast<uint32_t>(theirs[i].pcm[k])) {
        ADD_FAILURE() << what << " payload " << i << " sample " << k << ": " << out[k] << " vs " << theirs[i].pcm[k];
        return panics;
      }
    EXPECT_EQ((std::array<uint8_t, 4>{r.decoded, r.concealed, r.offPoint, r.inactiveOrSid}), theirs[i].report)
        << what << " payload " << i;
  }
  return panics;
}

#define NEED_REF(ref)          \
  auto ref = RustRef::start(); \
  if (!(ref)) GTEST_SKIP() << "built without BAILEYS_MLOW_RUST_REFERENCE"

}  // namespace

TEST(MlowDiff, EncoderRandomSpeechMatchesRust) {
  NEED_REF(ref);
  const int inputs = full() ? 1000 : 12;
  for (int k = 0; k < inputs; ++k) {
    Rng r{0x9e3779b97f4a7c15ull * static_cast<uint64_t>(k + 1)};
    expectSameEncode(*ref, speechLike(r, 83), "input " + std::to_string(k));  // ~5 s
    if (HasFatalFailure()) return;
  }
}

TEST(MlowDiff, EncoderExtremesMatchRust) {
  NEED_REF(ref);
  constexpr size_t n = kFrame * 12;
  const float inf = std::numeric_limits<float>::infinity(), nan = std::numeric_limits<float>::quiet_NaN();
  std::vector<std::pair<std::string, std::vector<float>>> cases;
  cases.emplace_back("silence", std::vector<float>(n, 0.0f));
  cases.emplace_back("dc", std::vector<float>(n, 0.5f));
  cases.emplace_back("full-scale square", std::vector<float>(n));
  for (size_t i = 0; i < n; ++i) cases.back().second[i] = (i / 40) % 2 ? 1.0f : -1.0f;
  cases.emplace_back("alternating", std::vector<float>(n));
  for (size_t i = 0; i < n; ++i) cases.back().second[i] = i % 2 ? 1.0f : -1.0f;
  cases.emplace_back("clipping", std::vector<float>(n));
  for (size_t i = 0; i < n; ++i) cases.back().second[i] = 3.0f * std::sin(static_cast<float>(i) * 0.03f);
  cases.emplace_back("impulse", std::vector<float>(n, 0.0f));
  cases.back().second[n / 2] = 1.0f;
  cases.emplace_back("nan and inf", std::vector<float>(n));
  for (size_t i = 0; i < n; ++i) {
    const float s = 0.3f * std::sin(static_cast<float>(i) * 0.05f);
    cases.back().second[i] = i % 97 == 0 ? nan : i % 89 == 0 ? inf : i % 83 == 0 ? -inf : s;
  }
  cases.emplace_back("denormals", std::vector<float>(n, 1e-40f));
  for (const auto& [name, pcm] : cases) expectSameEncode(*ref, pcm, name);
  std::vector<int16_t> sq(n);
  for (size_t i = 0; i < n; ++i) sq[i] = (i / 25) % 2 ? 32767 : -32768;
  expectSameEncode(*ref, sq, "i16 square");
}

TEST(MlowDiff, DecoderOwnPacketsMatchRust) {
  NEED_REF(ref);
  for (int k = 0; k < (full() ? 200 : 8); ++k) {
    Rng r{0xd1b54a32d192ed03ull * static_cast<uint64_t>(k + 1)};
    auto enc = std::make_unique<Encoder>();
    const auto packets = encodeOurs(*enc, speechLike(r, 40));
    EXPECT_EQ(expectSameDecode(*ref, 0, packets, "input " + std::to_string(k)), 0);
  }
}

TEST(MlowDiff, DecoderGarbageMatchesRust) {
  NEED_REF(ref);
  Rng r{12345};
  auto enc = std::make_unique<Encoder>();
  const auto valid = encodeOurs(*enc, speechLike(r, 60));
  const int total = full() ? 100000 : 6000;
  int panics = 0, done = 0;
  for (int batch = 0; done < total; ++batch) {
    std::vector<Bytes> payloads;
    for (int i = 0; i < 500; ++i, ++done) {
      Bytes p;
      const Bytes& base = valid[static_cast<size_t>(r.below(static_cast<int>(valid.size())))];
      switch (r.below(7)) {
        case 0:  // random bytes
          p.resize(static_cast<size_t>(r.below(400)));
          for (uint8_t& b : p) b = static_cast<uint8_t>(r.next());
          break;
        case 1:  // a valid packet with flipped bits
          p = base;
          for (int f = 0, nf = 1 + r.below(4); f < nf; ++f)
            p[static_cast<size_t>(r.below(static_cast<int>(p.size())))] ^= static_cast<uint8_t>(1 << r.below(8));
          break;
        case 2:  // truncated
          p.assign(base.begin(), base.begin() + r.below(static_cast<int>(base.size())));
          break;
        case 3:  // a valid TOC on a random body
          p.resize(1 + static_cast<size_t>(r.below(200)));
          for (uint8_t& b : p) b = static_cast<uint8_t>(r.next());
          p[0] = static_cast<uint8_t>((r.next() & 0x3f) | 0x40);
          break;
        case 4:  // a multiframe envelope of valid and broken packets
          p = {static_cast<uint8_t>(0x82 | (base[0] & 0x39)), static_cast<uint8_t>(1 + r.below(3)),
               static_cast<uint8_t>(base.size())};
          p.insert(p.end(), base.begin(), base.end());
          p.insert(p.end(), base.begin(), base.begin() + r.below(static_cast<int>(base.size())));
          break;
        case 5:  // a lost packet
          break;
        default: p = base; break;
      }
      payloads.push_back(std::move(p));
    }
    panics += expectSameDecode(*ref, batch % 3 == 0 ? 1 : 0, payloads, "batch " + std::to_string(batch));
    if (HasFailure()) return;
  }
  RecordProperty("rust_panics", panics);
  std::printf("[ garbage ] %d payloads, the Rust decoder panicked on %d\n", total, panics);
}

// Gilbert-Elliott loss at 1/5/20 %, bursts of 1-10 packets, then recovery.
TEST(MlowDiff, LossPatternsMatchRust) {
  NEED_REF(ref);
  Rng r{777};
  auto enc = std::make_unique<Encoder>();
  const auto packets = encodeOurs(*enc, speechLike(r, 300));
  for (const double loss : {0.01, 0.05, 0.20}) {
    std::vector<Bytes> stream;
    bool bad = false;
    int burst = 0;
    for (const Bytes& p : packets) {
      if (!bad && r.unit() < loss) bad = true, burst = 1 + r.below(10);
      stream.push_back(bad ? Bytes{} : p);
      if (bad && --burst == 0) bad = false;
    }
    EXPECT_EQ(expectSameDecode(*ref, 0, stream, "loss " + std::to_string(loss)), 0);
  }
}
