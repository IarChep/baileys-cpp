// The decoder: the Rust decoder.rs tests, and every fixture stream bit for bit against the
// Rust decoder (the harness).
#include <gtest/gtest.h>
#include <yyjson.h>

#include <bit>
#include <cmath>
#include <cstdlib>
#include <memory>
#include <vector>

#include "fixtures.h"
#include "rust_ref.h"
#include "voip/mlow/decoder.h"
#include "voip/mlow/packet.h"

using namespace wa::voip::mlow;
using namespace wa::voip::mlow::test;

namespace {

using Bytes = std::vector<uint8_t>;

std::vector<Bytes> hexFrames(const char* name) {
  const auto doc = fixtures::loadJson(name);
  std::vector<Bytes> out;
  size_t i, n;
  yyjson_val* v;
  yyjson_arr_foreach(yyjson_doc_get_root(doc.get()), i, n, v) out.push_back(fixtures::unhex(yyjson_get_str(v)));
  return out;
}

// Owns a decoder (it is ~20 KB) and its output buffer.
struct Dec {
  std::unique_ptr<Decoder> d = std::make_unique<Decoder>();
  std::vector<float> buf = std::vector<float>(kMaxPacketSamples);
  std::vector<float> decode(std::span<const uint8_t> p) {
    const size_t n = d->decode(p, buf);
    return {buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n)};
  }
  std::vector<float> decodeAll(const std::vector<Bytes>& frames) {
    std::vector<float> out;
    for (const Bytes& f : frames) {
      const auto pcm = decode(f);
      out.insert(out.end(), pcm.begin(), pcm.end());
    }
    return out;
  }
};

std::vector<float> refPcm(const char* name) {
  std::vector<float> out;
  for (const int16_t s : fixtures::loadRawS16(name)) out.push_back(static_cast<float>(s) / 32768.0f);
  return out;
}

bool silent(const std::vector<float>& v) {
  return std::all_of(v.begin(), v.end(), [](float s) { return s == 0.0f; });
}

double corr(const std::vector<float>& a, const std::vector<float>& b) {
  const size_t n = a.size();
  double ma = 0, mb = 0;
  for (size_t i = 0; i < n; ++i) ma += a[i], mb += b[i];
  ma /= static_cast<double>(n), mb /= static_cast<double>(n);
  double sxy = 0, sxx = 0, syy = 0;
  for (size_t i = 0; i < n; ++i) {
    const double da = a[i] - ma, db = b[i] - mb;
    sxy += da * db, sxx += da * da, syy += db * db;
  }
  return sxy / std::sqrt(sxx * syy);
}

double rms(std::span<const float> v) {
  double e = 0;
  for (const float x : v) e += static_cast<double>(x) * x;
  return std::sqrt(e / static_cast<double>(v.size()));
}

constexpr uint8_t k120ms[] = {0x58, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22};
constexpr uint8_t kOverrun[] = {0x58, 0x03, 0x1a, 0xfb, 0x0a};

}  // namespace

TEST(Mlow, MultiFramePacketDecodesToItsFullDuration) {
  const Toc toc = parseToc(0x58);
  EXPECT_EQ(toc.frameMs, 120);
  EXPECT_TRUE(toc.active && !toc.sid && !toc.stdOpus && !toc.lowRate);
  Dec d;
  EXPECT_EQ(d.decode(k120ms).size(), 6u * 320);
}

TEST(Mlow, SingleFramePacketDecodesToOneInternalFrame) {
  Dec d;
  EXPECT_EQ(d.decode(Bytes{0x48, 0xAA, 0xBB, 0xCC}).size(), 320u);
}

TEST(Mlow, TenMsActivePacketIsStillDropped) {
  Dec d;
  const auto out = d.decode(Bytes{0x40, 0xAA, 0xBB, 0xCC});
  EXPECT_EQ(out.size(), 160u);
  EXPECT_TRUE(silent(out));
  EXPECT_FALSE(d.d->hadError());
}

TEST(Mlow, DeclaredDurationSurvivesADtxTransition) {
  Dec d;
  d.decode(k120ms);
  EXPECT_EQ(d.d->lastPacketSamps(), 6u * 320);
  EXPECT_EQ(d.decode(Bytes{0x98, 0xAA, 0xBB, 0xCC}).size(), 6u * 320);  // SID declaring 120 ms
  EXPECT_EQ(d.d->lastPacketSamps(), 6u * 320);
  d.decode(Bytes{0x50, 0xAA, 0xBB, 0xCC});
  EXPECT_EQ(d.d->lastPacketSamps(), 3u * 320);
}

TEST(Mlow, MalformedMultiframeEnvelopeIsConcealedAndReported) {
  Dec d;
  Bytes envelope = {0x92, 0x02, 10};
  for (uint8_t i = 0; i < 10; ++i) envelope.push_back(i);
  const auto pcm = d.decode(envelope);
  const FrameReport r = d.d->takeFrameReport();
  EXPECT_EQ(r.concealed, 1);
  EXPECT_EQ(r.inactiveOrSid, 0);
  EXPECT_TRUE(silent(pcm));
}

// VoA = 00 frames carry background noise; the reference decodes them.
TEST(Mlow, DecodesDtxOff) {
  MLOW_NEED_FIXTURE("mlow_dtx_off_frames.json");
  const auto frames = hexFrames("mlow_dtx_off_frames.json");
  const auto ref = refPcm("ref_dtx_off_expected.raw");
  Dec d;
  std::vector<float> out;
  std::vector<std::pair<size_t, size_t>> spans;
  for (const Bytes& f : frames) {
    const size_t start = out.size();
    const auto pcm = d.decode(f);
    out.insert(out.end(), pcm.begin(), pcm.end());
    if ((f[0] & 0xC2) == 0) spans.emplace_back(start, out.size());
  }
  ASSERT_FALSE(spans.empty());
  ASSERT_EQ(out.size(), ref.size());
  double eRef = 0, eOurs = 0;
  size_t n = 0;
  for (const auto& [s, e] : spans)
    for (size_t i = s; i < e; ++i)
      eRef += static_cast<double>(ref[i]) * ref[i], eOurs += static_cast<double>(out[i]) * out[i], ++n;
  const double rmsRef = std::sqrt(eRef / static_cast<double>(n)), rmsOurs = std::sqrt(eOurs / static_cast<double>(n));
  EXPECT_GT(rmsRef, 0.01);
  EXPECT_GT(rmsOurs, rmsRef * 0.5);
}

TEST(Mlow, DecodesWasmDerived60msDtxFrames) {
  MLOW_NEED_FIXTURE("wasm_derived_frames.json");
  const auto frames = hexFrames("wasm_derived_frames.json");
  const auto ref = refPcm("wasm_derived_ref.raw");
  Dec d;
  int dtx = 0, audible = 0;
  for (size_t k = 0; k < frames.size(); ++k) {
    const auto out = d.decode(frames[k]);
    if ((frames[k][0] & 0xC2) != 0) continue;
    ++dtx;
    ASSERT_FALSE(out.empty());
    const double eOut = rms(out), eRef = rms(std::span(ref).subspan(k * 960, 960));
    if (eRef < 0.005) {
      EXPECT_LT(eOut, 0.02) << k;
      continue;
    }
    ++audible;
    EXPECT_GT(eOut, eRef * 0.5) << k;
  }
  EXPECT_GT(dtx, 0);
  EXPECT_GT(audible, 0);
}

TEST(Mlow, EndpointCheckAcceptsAWellFormedPacket) {
  MLOW_NEED_FIXTURE("mlow_120ms_frames.json");
  Dec d;
  for (const Bytes& f : hexFrames("mlow_120ms_frames.json")) EXPECT_FALSE(silent(d.decode(f)));
}

TEST(Mlow, EndpointCheckRejectsAnOverrunningBody) {
  Dec d;
  const auto out = d.decode(kOverrun);
  EXPECT_EQ(out.size(), 6u * 320);
  EXPECT_TRUE(silent(out));
}

TEST(Mlow, ConcealedFrameDoesNotContaminateTheNext) {
  MLOW_NEED_FIXTURE("inbound_capture_frames.json");
  const Bytes real = hexFrames("inbound_capture_frames.json")[0];
  Dec fresh, contaminated;
  const auto want = fresh.decode(real);
  EXPECT_TRUE(silent(contaminated.decode(kOverrun)));
  EXPECT_EQ(contaminated.decode(real), want);
}

TEST(Mlow, MultiFrameFixtureHalvesStayInStep) {
  MLOW_NEED_FIXTURE("mlow_120ms_frames.json");
  const auto frames = hexFrames("mlow_120ms_frames.json");
  ASSERT_EQ(frames.size(), 8u);
  for (const Bytes& f : frames) EXPECT_EQ(f[0], 0x58);
  EXPECT_EQ(fixtures::loadRawS16("ref_120ms_expected.raw").size(), frames.size() * 6 * 320);
}

TEST(Mlow, Decodes120msCapture) {
  MLOW_NEED_FIXTURE("mlow_120ms_frames.json");
  Dec d;
  const auto out = d.decodeAll(hexFrames("mlow_120ms_frames.json"));
  const auto ref = refPcm("ref_120ms_expected.raw");
  ASSERT_EQ(out.size(), ref.size());
  EXPECT_GT(corr(ref, out), 0.999);
}

TEST(Mlow, DecodesWasmDerived120ms) {
  MLOW_NEED_FIXTURE("wasm_derived_120ms_frames.json");
  Dec d;
  const auto out = d.decodeAll(hexFrames("wasm_derived_120ms_frames.json"));
  const auto ref = refPcm("wasm_derived_120ms_ref.raw");
  ASSERT_EQ(out.size(), ref.size());
  EXPECT_GT(corr(ref, out), 0.95);
}

TEST(Mlow, MultiFramePacketDoesNotPoisonLaterFrames) {
  MLOW_NEED_FIXTURE("inbound_capture_frames.json");
  Dec d;
  d.decode(k120ms);
  const auto after = d.decode(hexFrames("inbound_capture_frames.json")[0]);
  EXPECT_EQ(after.size(), 960u);
  EXPECT_FALSE(silent(after));
}

TEST(Mlow, DecodesInboundCapture) {
  MLOW_NEED_FIXTURE("inbound_capture_frames.json");
  Dec d;
  const auto out = d.decodeAll(hexFrames("inbound_capture_frames.json"));
  const auto ref = refPcm("ref_usesmpl_expected.raw");
  ASSERT_EQ(out.size(), ref.size());
  EXPECT_GT(corr(ref, out), 0.95);
}

// LCG buffers, then every bit flip and truncation of the capture frames, through one decoder:
// no crash, bounded output (decoder.rs fuzz_decode_no_panic_bounded_output). Every 8th input
// unless MLOW_FULL is set (tools/check.sh full).
TEST(Mlow, FuzzCorpusNeverOverEmits) {
  MLOW_NEED_FIXTURE("inbound_capture_frames.json");
  const size_t stride = std::getenv("MLOW_FULL") ? 1 : 8;
  Dec d;
  size_t count = 0;
  const auto check = [&](std::span<const uint8_t> in) {
    if (count++ % stride == 0) ASSERT_LE(d.decode(in).size(), kMaxPacketSamples);
  };
  uint32_t seed = 0x12345678;
  const auto next = [&] { return seed = seed * 1664525u + 1013904223u; };
  for (int k = 0; k < 8000; ++k) {
    Bytes buf(next() % 400);
    for (uint8_t& b : buf) b = static_cast<uint8_t>(next() >> 24);
    check(buf);
  }
  for (const Bytes& frame : hexFrames("inbound_capture_frames.json")) {
    for (size_t i = 0; i < frame.size(); ++i) {
      for (int bit = 0; bit < 8; ++bit) {
        Bytes m = frame;
        m[i] ^= static_cast<uint8_t>(1 << bit);
        check(m);
      }
      check(std::span(frame).first(i));
    }
    check(frame);
  }
  EXPECT_EQ(count, 149104u);
}

TEST(Mlow, UnsupportedFramesDropCleanWithoutDesync) {
  MLOW_NEED_FIXTURE("inbound_capture_frames.json");
  const Bytes real = hexFrames("inbound_capture_frames.json")[0];
  Dec d;
  const auto normal = d.decode(real);
  EXPECT_EQ(normal.size(), 960u);
  EXPECT_FALSE(silent(normal));
  for (const auto& [toc, len] : {std::pair{0x70, 960u}, {0x54, 960u}, {0x40, 160u}}) {
    const auto out = d.decode(Bytes{static_cast<uint8_t>(toc), 0xAA, 0xBB, 0xCC});
    EXPECT_EQ(out.size(), len) << toc;
    EXPECT_TRUE(silent(out)) << toc;
  }
  EXPECT_FALSE(d.d->hadError());
  EXPECT_FALSE(silent(d.decode(real)));
}

TEST(Mlow, SidFrameIsSilencedNotDropped) {
  MLOW_NEED_FIXTURE("inbound_capture_frames.json");
  const Bytes real = hexFrames("inbound_capture_frames.json")[0];
  Dec d;
  EXPECT_FALSE(silent(d.decode(real)));
  const auto sid = d.decode(Bytes{0x80, 0xAA, 0xBB, 0xCC});
  EXPECT_EQ(sid.size(), 160u);
  EXPECT_TRUE(silent(sid));
  EXPECT_EQ(d.d->droppedUnsupported(), 0u);
  EXPECT_FALSE(d.d->hadError());
  d.decode(Bytes{0x60, 0xAA, 0xBB, 0xCC});
  EXPECT_EQ(d.d->droppedUnsupported(), 1u);
  EXPECT_FALSE(silent(d.decode(real)));
}

TEST(Mlow, RedEnvelopeDecodesToBareMain) {
  MLOW_NEED_FIXTURE("inbound_capture_frames.json");
  const Bytes bare = hexFrames("inbound_capture_frames.json")[0];
  Dec bareDec, redDec;
  const auto want = bareDec.decode(bare);
  Bytes env = {0x80, 2, 0x00, 0xAA, 0xBB};
  env.insert(env.end(), bare.begin(), bare.end());
  redDec.d->setRedundancy(1);
  EXPECT_EQ(redDec.decode(env), want);
  EXPECT_FALSE(redDec.d->hadError());
}

TEST(Mlow, TwoDecodersIndependent) {
  MLOW_NEED_FIXTURE("inbound_capture_frames.json");
  const auto a = hexFrames("inbound_capture_frames.json");
  const auto b = hexFrames("wasm_derived_frames.json");
  Dec soloA, soloB, x, y;
  const auto wantA = soloA.decodeAll(a), wantB = soloB.decodeAll(b);
  std::vector<float> gotA, gotB;
  for (size_t i = 0; i < std::max(a.size(), b.size()); ++i) {
    if (i < a.size()) {
      const auto p = x.decode(a[i]);
      gotA.insert(gotA.end(), p.begin(), p.end());
    }
    if (i < b.size()) {
      const auto p = y.decode(b[i]);
      gotB.insert(gotB.end(), p.begin(), p.end());
    }
  }
  EXPECT_EQ(gotA, wantA);
  EXPECT_EQ(gotB, wantB);
}

TEST(Mlow, ResetEqualsFresh) {
  MLOW_NEED_FIXTURE("inbound_capture_frames.json");
  const auto frames = hexFrames("inbound_capture_frames.json");
  Dec fresh, used;
  used.decodeAll(frames);
  used.d->reset();
  EXPECT_EQ(used.decodeAll(frames), fresh.decodeAll(frames));
}

// Every fixture stream, PCM and report bit for bit against the Rust decoder.
TEST(MlowDiff, DecoderMatchesRustOnEveryFixtureStream) {
  MLOW_NEED_FIXTURE("inbound_capture_frames.json");
  auto ref = RustRef::start();
  if (!ref) GTEST_SKIP() << "built without BAILEYS_MLOW_RUST_REFERENCE";
  for (const char* name : {"inbound_capture_frames.json", "wasm_derived_frames.json", "wasm_derived_120ms_frames.json",
                           "mlow_dtx_off_frames.json", "mlow_120ms_frames.json"}) {
    const auto frames = hexFrames(name);
    ref->reset();
    const auto want = ref->decode(0, frames);
    Dec d;
    ASSERT_EQ(want.size(), frames.size());
    for (size_t i = 0; i < frames.size(); ++i) {
      const auto got = d.decode(frames[i]);
      const FrameReport r = d.d->takeFrameReport();
      ASSERT_EQ(got.size(), want[i].pcm.size()) << name << " packet " << i;
      for (size_t k = 0; k < got.size(); ++k)
        ASSERT_EQ(std::bit_cast<uint32_t>(got[k]), std::bit_cast<uint32_t>(want[i].pcm[k]))
            << name << " packet " << i << " sample " << k << ": " << got[k] << " vs " << want[i].pcm[k];
      EXPECT_EQ((std::array<uint8_t, 4>{r.decoded, r.concealed, r.offPoint, r.inactiveOrSid}), want[i].report)
          << name << " packet " << i;
    }
  }
}
