// The encoder's analysis blocks: the Rust smpl_lpc, smpl_perc, smpl_vad, smpl_signal_mode,
// smpl_pitch_enc, smpl_lsf_quant and smpl_celp tests, at their tolerances against the C and WASM
// dumps (bit-exactness against Rust is the encoder's end-to-end test).
#include <gtest/gtest.h>

#include <bit>
#include <cmath>
#include <numbers>
#include <vector>

#include "fixtures.h"
#include "voip/mlow/analysis_lpc.h"
#include "voip/mlow/analysis_perc.h"
#include "voip/mlow/math.h"

using namespace wa::voip::mlow;
using namespace wa::voip::mlow::test;

namespace {

std::vector<float> floats(const Cbor& arr) {
  std::vector<float> out;
  for (const Cbor& v : arr.array()) out.push_back(static_cast<float>(v.number()));
  return out;
}
template <size_t N>
std::array<float, N> farr(const Cbor& arr) {
  const auto v = floats(arr);
  std::array<float, N> out{};
  EXPECT_EQ(v.size(), N);
  std::copy_n(v.begin(), std::min(N, v.size()), out.begin());
  return out;
}

}  // namespace

// ---- smpl_lpc ----

TEST(MlowLpc, WindowsMatchPerCallGeneration) {
  constexpr float kPi = 3.1415926535897f;
  for (const bool useLong : {true, false}) {
    const size_t trailing = useLong ? 64 : 32;
    for (const float scale : {0.0f, -0.0f, 0.001f, -1.0f, 32768.0f}) {
      LpcBuf in{};
      for (size_t i = 0; i < in.size(); ++i) in[i] = (static_cast<float>(i) - 224.0f) * scale;
      const LpcBuf out = windowLpc20(in, useLong);
      for (size_t i = 0; i < in.size(); ++i) {
        float want = 0.0f;
        if (i < 264) want = in[i] * m::sinf((static_cast<float>(i) + 1.0f) / 265.0f * kPi / 2.0f);
        else if (i < 384) want = in[i];
        else if (i < 384 + trailing)
          want = in[i] *
                 m::cosf((static_cast<float>(i - 384) + 1.0f) / (static_cast<float>(trailing) + 1.0f) * kPi / 2.0f);
        ASSERT_EQ(std::bit_cast<uint32_t>(out[i]), std::bit_cast<uint32_t>(want))
            << useLong << " " << scale << " " << i;
      }
    }
  }
}

TEST(MlowLpc, A2nlsfMatchesC) {
  MLOW_NEED_FIXTURE("lsf_quant_io.cbor.zst");
  const Cbor recs = fixtures::loadCbor("lsf_quant_io.cbor.zst");
  ASSERT_GT(recs.size(), 0u);
  for (const Cbor& r : recs.array()) {
    const auto a = farr<17>(r.at("A"));
    const auto want = floats(r.at("lsf"));
    const Nlsf got = a2nlsf16(a);
    for (size_t k = 0; k < kLpcOrder; ++k) ASSERT_NEAR(got[k], want[k], 1e-4) << k;
  }
}

TEST(MlowLpc, FrontEndMatchesC) {
  MLOW_NEED_FIXTURE("fe_dump.cbor.zst");
  const Cbor recs = fixtures::loadCbor("fe_dump.cbor.zst");
  ASSERT_GE(recs.size(), 12u);
  float worstWin = 0;
  for (const Cbor& r : recs.array()) {
    const auto buf = farr<kLpcBufLen>(r.at("lpcbuf"));
    const LpcBuf win = windowLpc20(buf, r.at("numframe").integer() < 2);
    const auto wantWin = floats(r.at("windowed"));
    for (size_t k = 0; k < win.size(); ++k) worstWin = std::max(worstWin, std::fabs(win[k] - wantWin[k]));
    Lpc a{};
    PowerSpectrum f2{};
    lpcAnalyzeUnexpanded(win, a, f2);
    bweExpand(a, 0.9999f);  // the C dump's older tuning
    const auto wantA = floats(r.at("A"));
    float rd = 0;
    for (size_t k = 0; k <= kLpcOrder; ++k) rd = std::max(rd, std::fabs(a[k] - wantA[k]));
    if (r.at("R")[0].number() > 1e-7) EXPECT_LT(rd, 5e-3f);
  }
  EXPECT_LT(worstWin, 1e-6f);
}

TEST(MlowLpc, MatchesWasmFrontEnd) {
  MLOW_NEED_FIXTURE("wasm_fe.cbor.zst");
  const Cbor recs = fixtures::loadCbor("wasm_fe.cbor.zst");
  ASSERT_EQ(recs.size(), 330u);
  for (size_t i = 0; i < recs.size(); ++i) {
    const Cbor& r = recs[i];
    const LpcBuf win = windowLpc20(farr<kLpcBufLen>(r.at("lpcbuf")), r.at("numframe").integer() < 2);
    const auto wantWin = floats(r.at("windowed"));
    for (size_t k = 0; k < win.size(); ++k) ASSERT_NEAR(win[k], wantWin[k], 1e-6) << i;
    Lpc a{};
    PowerSpectrum f2{};
    lpcAnalyze(win, a, f2);
    const auto wantA = floats(r.at("A"));
    float maxErr = 0, errSum = 0, peak = 0;
    for (size_t k = 0; k < a.size(); ++k) {
      const float e = std::fabs(a[k] - wantA[k]);
      maxErr = std::max(maxErr, e);
      errSum += e;
    }
    for (const float x : win) peak = std::max(peak, std::fabs(x));
    EXPECT_TRUE(maxErr < 5e-3f || errSum * peak < 1.0f / 32768.0f) << i;
    std::array<double, kLpcOrder + 1> oracleR{};
    for (size_t k = 0; k < oracleR.size(); ++k) oracleR[k] = r.at("R")[k].number();
    const Lpc solved = lpcSolve(oracleR);
    const auto wantSolved = floats(r.at("A_before_bwe"));
    for (size_t k = 0; k < solved.size(); ++k) ASSERT_NEAR(solved[k], wantSolved[k], 1e-5) << i;
    const auto wantF2 = floats(r.at("F2"));
    float scale = 1e-8f;
    for (const float v : wantF2) scale = std::max(scale, v);
    for (size_t k = 0; k < f2.size(); ++k) ASSERT_NEAR(f2[k], wantF2[k], scale * 1e-5f) << i;
  }
}

#if defined(__GLIBC__)
// The DCT cosine table equals glibc's cos (two entries are patched to it): the autocorrelation
// and the LPC solve come out the same as with the reference's table, bit for bit.
TEST(MlowLpc, AutocorrelationUsesGlibcCosine) {
  constexpr double kPi = static_cast<double>(3.1415926535897f), kTwoPi = 2.0 * kPi;
  std::vector<std::vector<double>> rows;
  const auto row = [&](double domega, double scale) {
    std::vector<double> v;
    double omega = 0.0;
    for (int k = 0; k < 128; ++k) {
      v.push_back(std::cos(omega) * scale);
      double r = std::fmod(omega + domega, kTwoPi);
      if (r < 0.0) r += kTwoPi;
      omega = r;
    }
    rows.push_back(v);
  };
  for (int j = 0; j < 8; ++j) row((1 + j * 2) * kTwoPi / 512, 2.0 / 512);
  for (int j = 0; j < 4; ++j) row((2 + j * 4) * kTwoPi / 512, 1.0 / 512);
  for (int j = 0; j < 4; ++j) row((4 + j * 4) * kTwoPi / 512, 1.0 / 512);
  uint32_t seed = 1;
  for (int trial = 0; trial < 200; ++trial) {
    LpcBuf buf{};
    for (float& x : buf) x = static_cast<float>(static_cast<int32_t>(seed = seed * 1664525u + 1013904223u)) * 0x1p-31f;
    Lpc a{};
    PowerSpectrum f2{};
    lpcAnalyzeUnexpanded(buf, a, f2);
    std::vector<double> f(f2.begin(), f2.end());
    double sum = 0;
    std::array<double, 128> dif{}, ss{}, sd{};
    for (int n = 0; n < 128; ++n) {
      sum += f[n] + f[128 + n];
      dif[n] = f[n] - f[256 - n];
      ss[n] = f[n] + f[256 - n] + f[128 + n] + f[128 - n];
      sd[n] = f[n] + f[256 - n] - f[128 + n] - f[128 - n];
    }
    dif[0] *= 0.5;
    std::array<double, 17> r{};
    r[0] = (2.0 * sum - f[0] + f[256]) / 512;
    const auto dot = [](const std::vector<double>& t, const std::array<double, 128>& x) {
      double s = 0;
      for (size_t k = 0; k < 128; ++k) s += t[k] * x[k];
      return s;
    };
    for (size_t j = 0; j < 8; ++j) r[1 + j * 2] = dot(rows[j], dif);
    for (size_t j = 0; j < 4; ++j) r[2 + j * 4] = dot(rows[8 + j], sd);
    for (size_t j = 0; j < 4; ++j) r[4 + j * 4] = dot(rows[12 + j], ss);
    EXPECT_EQ(lpcSolve(r), a) << trial;
  }
}
#endif

// ---- smpl_perc ----

namespace {

std::vector<std::vector<float>> fftSignals(size_t n) {
  constexpr float kPi = 3.1415926535897f;
  std::vector<float> noise(n), tone(n), impulse(n), step(n);
  uint32_t seed = 12345;
  for (float& v : noise) {
    seed = seed * 196314165u + 907633515u;
    v = static_cast<float>(seed >> 8) / static_cast<float>(1u << 23) - 1.0f;
  }
  for (size_t i = 0; i < n; ++i) {
    const float t = static_cast<float>(i) / static_cast<float>(n);
    tone[i] = m::sinf(2.0f * kPi * 13.0f * t) * (0.5f - 0.5f * m::cosf(2.0f * kPi * t));
    step[i] = i < n / 2 ? 1.0f : -1.0f;
  }
  impulse[n / 3] = 1.0f;
  return {tone, noise, impulse, step};
}

}  // namespace

TEST(MlowPerc, RfftIsCloseToTheExactDft) {
  for (const size_t n : {size_t{512}, size_t{576}}) {
    for (const auto& x : fftSignals(n)) {
      std::vector<float> f(n);
      rfftForward(x, f);
      std::vector<double> exact(n);
      const auto bin = [&](size_t k, double& re, double& im) {
        re = im = 0;
        for (size_t j = 0; j < n; ++j) {
          const double ang = -2.0 * std::numbers::pi * static_cast<double>(k * j) / static_cast<double>(n);
          re += x[j] * std::cos(ang);
          im += x[j] * std::sin(ang);
        }
      };
      double re, im, rms = 0, dist = 0;
      bin(0, exact[0], im);
      bin(n / 2, exact[1], im);
      for (size_t k = 1; k < n / 2; ++k) {
        bin(k, re, im);
        exact[2 * k] = re, exact[2 * k + 1] = im;
      }
      for (size_t k = 0; k < n; ++k) rms += exact[k] * exact[k], dist = std::max(dist, std::fabs(f[k] - exact[k]));
      EXPECT_LE(dist, 1e-4 * std::sqrt(rms / static_cast<double>(n))) << n;
    }
  }
}

TEST(MlowPerc, RfftRoundTripIsUnnormalizedIdentity) {
  for (const size_t n : {size_t{512}, size_t{576}})
    for (const auto& x : fftSignals(n)) {
      std::vector<float> f(n), back(n);
      rfftForward(x, f);
      rfftBackward(f, back);
      for (size_t i = 0; i < n; ++i) {
        const float want = x[i] * static_cast<float>(n);
        ASSERT_NEAR(back[i], want, 1e-1 * (1.0 + std::fabs(want))) << n << " " << i;
      }
    }
}

TEST(MlowPerc, PowerSpectrumOfCosine) {
  constexpr size_t n = kPercwNfft, k = 9;
  std::vector<float> x(n), f(n);
  for (size_t i = 0; i < n; ++i)
    x[i] = m::cosf(2.0f * 3.1415926535897f * static_cast<float>(k) * static_cast<float>(i) / static_cast<float>(n));
  rfftForward(x, f);
  const float expected = (n / 2.0f) * (n / 2.0f);
  EXPECT_NEAR(f[2 * k] * f[2 * k] + f[2 * k + 1] * f[2 * k + 1], expected, 1e-2 * expected);
  EXPECT_LT(f[80] * f[80] + f[81] * f[81], 1e-2 * expected);
}

TEST(MlowPerc, PercModelSmoke) {
  PercModelState st;
  std::array<float, kPercMaxLResp> r{};
  percModel(st, std::vector<float>(320, 0.0f), 20, false, r);
  for (const float v : r) EXPECT_LT(std::fabs(v), 1e-6f);
  PercModelState st2;
  percModel(st2, std::vector<float>(320, 1.0f), 20, false, r);
  EXPECT_GT(r[0], 0.0f);
  std::array<float, kPercRespLen> a{};
  percAc2a(r, kPercEmphV[0], kPercRespLen, kPercReg, a);
  EXPECT_EQ(a[0], 1.0f);
}

TEST(MlowPerc, PercAc2aWritesOnlyItsLength) {
  std::array<float, kPercMaxLResp> corr{};
  for (size_t i = 0; i < corr.size(); ++i) corr[i] = m::powf(0.8f, static_cast<float>(i));
  for (const int len : {32, 17, 32}) {
    std::array<float, kPercMaxLResp> a;
    a.fill(NAN);
    percAc2a(corr, -0.72f, len, kPercReg, std::span(a).first(static_cast<size_t>(len)));
    for (int i = 0; i < len; ++i) EXPECT_FALSE(std::isnan(a[static_cast<size_t>(i)]));
    for (size_t i = static_cast<size_t>(len); i < a.size(); ++i) EXPECT_TRUE(std::isnan(a[i]));
  }
}

TEST(MlowPerc, BitrateControllerRuns) {
  BitrateController bc;
  const BitrateControllerInputs enc{.payloadSizeMs = 20, .mainBitRate = 16000, .complexity = 5};
  const auto out = bc.control(enc, 0, 1, 0.9f, 1.5f, 0.3f, 1, 100.0f, 80.0f, 0, 320, 80);
  EXPECT_EQ(out.maxPulsesPerSubfr[0], 0);
  EXPECT_GE(out.maxPulsesPerSubfr[1], 1);
  EXPECT_TRUE(std::isfinite(out.subfrImportance[1]));
}

TEST(MlowPerc, BitrateControllerActiveUnvoicedBudgetMatchesC) {
  BitrateController bc;
  const BitrateControllerInputs enc{.payloadSizeMs = 60, .mainBitRate = 20000, .complexity = 8};
  EXPECT_EQ(bc.control(enc, 0, 1, 0.9961f, 0.2f, -0.18f, 0, 3.0e-5f, 5.0e-5f, 0, 320, 80).maxPulsesPerSubfr[1], 23);
}

// ---- smpl_vad / smpl_signal_mode ----

#include <yyjson.h>

#include "voip/mlow/analysis_vad.h"

TEST(MlowVad, SilenceGivesLowActivity) {
  VadState vad;
  const auto r = vad.processPacket(std::vector<int16_t>(960, 0), 320);
  for (const float v : r.vadResults) EXPECT_LE(v, 0.05f);
}

TEST(MlowVad, OnsetOfSpeechLikeSignalIsActive) {
  VadState vad;
  const std::vector<int16_t> quiet(960, 0);
  for (int i = 0; i < 30; ++i) vad.processPacket(quiet, 320);
  uint32_t seed = 0x12345678;
  std::vector<int16_t> loud(960);
  for (size_t i = 0; i < loud.size(); ++i) {
    const float t = static_cast<float>(i) / 16000.0f, pi = std::numbers::pi_v<float>;
    const float tone =
        m::sinf(2.0f * pi * 200.0f * t) + m::sinf(2.0f * pi * 900.0f * t) + m::sinf(2.0f * pi * 2500.0f * t);
    seed = seed * 1664525u + 1013904223u;
    const float noise = static_cast<float>(seed >> 16) / 65536.0f - 0.5f;
    loud[i] = static_cast<int16_t>(6000.0f * (tone / 3.0f + 0.2f * noise));
  }
  const auto r = vad.processPacket(loud, 320);
  EXPECT_GT(std::max({r.vadResults[0], r.vadResults[1], r.vadResults[2]}), 0.5f);
}

TEST(MlowVad, MatchesCGroundTruth) {
  MLOW_NEED_FIXTURE("vad_ground_truth.json");
  const auto pcm = fixtures::loadRawS16("synth_mic.raw");
  VadState vad;
  std::vector<std::pair<float, int>> results;
  for (size_t p = 0; p + 960 <= pcm.size(); p += 960) {
    const auto r = vad.processPacket(std::span(pcm).subspan(p, 960), 320);
    for (const float v : r.vadResults) results.emplace_back(v, r.codedAsActiveVoice ? 1 : 0);
  }
  const auto doc = fixtures::loadJson("vad_ground_truth.json");
  size_t i, n;
  yyjson_val* rec;
  yyjson_arr_foreach(yyjson_doc_get_root(doc.get()), i, n, rec) {
    const auto idx = static_cast<size_t>(yyjson_get_uint(yyjson_obj_get(rec, "pkt")) * 3 +
                                         yyjson_get_uint(yyjson_obj_get(rec, "frame")));
    EXPECT_NEAR(results.at(idx).first, yyjson_get_num(yyjson_obj_get(rec, "spact")), 1e-4) << idx;
    EXPECT_EQ(results.at(idx).second, yyjson_get_int(yyjson_obj_get(rec, "cav"))) << idx;
  }
}

TEST(MlowVad, MatchesWasmRouting) {
  MLOW_NEED_FIXTURE("wasm_derived_vad.json");
  const auto pcm = fixtures::loadRawS16("synth_mic.raw");
  const auto doc = fixtures::loadJson("wasm_derived_vad.json");
  yyjson_val* gt = yyjson_doc_get_root(doc.get());
  ASSERT_EQ(yyjson_arr_size(gt), 110u);
  VadState vad;
  int active = 0;
  for (size_t p = 0; p < 110; ++p) {
    const auto r = vad.processPacket(std::span(pcm).subspan(p * 960, 960), 320);
    const int want = static_cast<int>(yyjson_get_int(yyjson_obj_get(yyjson_arr_get(gt, p), "cav")));
    EXPECT_EQ(r.codedAsActiveVoice ? 1 : 0, want) << p;
    active += want;
  }
  EXPECT_EQ(active, 99);
}

TEST(MlowVad, SpeechActivityMatchesWasm) {
  MLOW_NEED_FIXTURE("wasm_signal_mode.cbor.zst");
  const Cbor recs = fixtures::loadCbor("wasm_signal_mode.cbor.zst");
  ASSERT_EQ(recs.size(), 330u);
  const auto pcm = fixtures::loadRawS16("synth_mic.raw");
  VadState vad;
  for (size_t p = 0; p < 110; ++p) {
    const auto r = vad.processPacket(std::span(pcm).subspan(p * 960, 960), 320);
    for (size_t f = 0; f < 3; ++f)
      EXPECT_EQ(r.vadResults[f], static_cast<float>(recs[p * 3 + f].at("sp_act_prob").number())) << p << "/" << f;
  }
}

TEST(MlowSigMode, MatchesCGroundTruth) {
  MLOW_NEED_FIXTURE("sigmode_ground_truth.cbor.zst");
  const Cbor recs = fixtures::loadCbor("sigmode_ground_truth.cbor.zst");
  ASSERT_GE(recs.size(), 12u);
  VuvMode vuv;
  float maxErr = 0, maxHarmErr = 0;
  for (const Cbor& r : recs.array()) {
    const float avgLag = static_cast<float>(r.at("avg_lag").number()), harm = static_cast<float>(r.at("harm").number());
    const auto f2 = farr<kFLen>(r.at("F2"));
    if (avgLag > 33.0f) maxHarmErr = std::max(maxHarmErr, std::fabs(harmStrengthAt(avgLag, buildF2w(f2)) - harm));
    const float vs = getSignalMode(static_cast<float>(r.at("pitchcorr").number()), floats(r.at("lags")), avgLag, harm,
                                   f2, static_cast<float>(r.at("sp_act_prob").number()), vuv, -0.1038f);
    maxErr = std::max(maxErr, std::fabs(vs - static_cast<float>(r.at("vstr").number())));
    EXPECT_EQ(vs > 0.0f, r.at("voiced").integer() != 0);
  }
  EXPECT_LT(maxErr, 1e-4f);
  EXPECT_LT(maxHarmErr, 0.05f);
}

TEST(MlowSigMode, MatchesWasm) {
  MLOW_NEED_FIXTURE("wasm_signal_mode.cbor.zst");
  const Cbor recs = fixtures::loadCbor("wasm_signal_mode.cbor.zst");
  ASSERT_EQ(recs.size(), 330u);
  for (size_t i = 0; i < recs.size(); ++i) {
    const Cbor& r = recs[i];
    const auto in = floats(r.at("vuv_in"));
    VuvMode st{.nrgLoBgn = in[2], .nrgHiBgn = in[3], .voicingPrev = in[0], .lastLagPrev = in[1]};
    const float vs =
        getSignalMode(static_cast<float>(r.at("pitchcorr").number()), floats(r.at("lags")),
                      static_cast<float>(r.at("avg_lag").number()), static_cast<float>(r.at("harm").number()),
                      farr<kFLen>(r.at("F2")), static_cast<float>(r.at("sp_act_prob").number()), st);
    EXPECT_NEAR(vs, r.at("vstr").number(), 1e-5) << i;
    const auto out = floats(r.at("vuv_out"));
    const float got[4] = {st.voicingPrev, st.lastLagPrev, st.nrgLoBgn, st.nrgHiBgn};
    for (size_t k = 0; k < 4; ++k) EXPECT_NEAR(got[k], out[k], 1e-5 * std::max(std::fabs(out[k]), 1.0f)) << i;
    EXPECT_EQ(vs > 0.0f && r.at("cav").integer() != 0 ? 1 : 0, r.at("voiced").integer()) << i;
  }
}

// ---- smpl_pitch_enc ----

#include "voip/mlow/analysis_pitch.h"

TEST(MlowPitch, MatchesCGroundTruth) {
  MLOW_NEED_FIXTURE("pitchio_ground_truth.cbor.zst");
  const Cbor recs = fixtures::loadCbor("pitchio_ground_truth.cbor.zst");
  ASSERT_GE(recs.size(), 30u);
  PitchEstState st;
  float maxPc = 0, maxAvg = 0, maxHarm = 0;
  int checked = 0;
  for (const Cbor& r : recs.array()) {
    const bool cav = r.at("cav").integer() != 0;
    st.prevLagblk = static_cast<int>(r.at("prev_lagblk").integer());
    st.prevLagidx = static_cast<int>(r.at("prev_lagidx").integer());
    const auto ltp = farr<kMaxLtpBufLen>(r.at("ltp_buf"));
    const PitchEstimate res = estimatePitch(st, ltp, farr<kFLen>(r.at("F2")), cav,
                                            {.survivors = 24, .previousWeight = 0.7981f, .deltaWeight = 0.1439f});
    if (!cav) continue;
    maxPc = std::max(maxPc, std::fabs(res.pitchcorr - static_cast<float>(r.at("pitchcorr").number())));
    maxAvg = std::max(maxAvg, std::fabs(res.avgLag - static_cast<float>(r.at("avg_lag").number())));
    maxHarm = std::max(maxHarm, std::fabs(res.harmStrength - static_cast<float>(r.at("harm").number())));
    for (size_t sf = 0; sf < 8; ++sf) EXPECT_EQ(res.laginds[sf], r.at("laginds")[sf].integer()) << checked;
    EXPECT_EQ(res.blocksegIdx, r.at("blockseg_idx").integer()) << checked;
    ++checked;
  }
  EXPECT_GE(checked, 20);
  EXPECT_LT(maxPc, 1e-3f);
  EXPECT_LT(maxAvg, 1e-3f);
  EXPECT_LT(maxHarm, 0.05f);
}

TEST(MlowPitch, MatchesWasm) {
  MLOW_NEED_FIXTURE("wasm_pitch.cbor.zst");
  const Cbor recs = fixtures::loadCbor("wasm_pitch.cbor.zst");
  ASSERT_EQ(recs.size(), 330u);
  for (size_t i = 0; i < recs.size(); ++i) {
    const Cbor& r = recs[i];
    PitchEstState st{.prevLag = static_cast<float>(r.at("prev_lag").number()),
                     .prevPitchCorr = static_cast<float>(r.at("prev_pitch_corr").number()),
                     .prevLagblk = static_cast<int>(r.at("prev_lagblk").integer()),
                     .prevLagidx = static_cast<int>(r.at("prev_lagidx").integer())};
    const PitchEstimate res =
        estimatePitch(st, farr<kMaxLtpBufLen>(r.at("ltp_buf")), farr<kFLen>(r.at("F2")), r.at("cav").integer() != 0,
                      {.survivors = static_cast<int>(r.at("numstates").integer()),
                       .lowComplexity = r.at("low_complexity").integer() != 0,
                       .lowRate = r.at("low_rate").integer() != 0});
    EXPECT_NEAR(res.pitchcorr, r.at("pitchcorr").number(), 1e-3) << i;
    EXPECT_NEAR(res.avgLag, r.at("avg_lag").number(), 1e-3) << i;
    EXPECT_NEAR(res.harmStrength, r.at("harm").number(), 0.05) << i;
    for (size_t sf = 0; sf < 8; ++sf) EXPECT_EQ(res.laginds[sf], r.at("laginds")[sf].integer()) << i;
    EXPECT_EQ(res.blocksegIdx, r.at("blockseg_idx").integer()) << i;
  }
}

// ---- smpl_lsf_quant ----

#include "voip/mlow/lsf_quant.h"

namespace {

LsfQuantResult quantRecord(const Cbor& r, std::span<const float> prev, bool cond, const Nlsf& nlsf) {
  const auto a = farr<17>(r.at("A"));
  const int voiced = static_cast<int>(r.at("voiced").integer()), lowRate = static_cast<int>(r.at("lowRate").integer());
  const float rdw = static_cast<float>(r.at("RDw_adj").number());
  const int surv = static_cast<int>(r.at("surv").integer());
  return cond ? lsfQuantCond(a, nlsf, prev, voiced, lowRate, rdw, surv) : lsfQuant(a, nlsf, voiced, lowRate, rdw, surv);
}

}  // namespace

TEST(MlowLsfQuant, MatchesC) {
  MLOW_NEED_FIXTURE("lsf_quant_io.cbor.zst");
  const Cbor recs = fixtures::loadCbor("lsf_quant_io.cbor.zst");
  ASSERT_GE(recs.size(), 12u);
  for (size_t n = 0; n < recs.size(); ++n) {
    const Cbor& r = recs[n];
    const LsfQuantResult res =
        quantRecord(r, floats(r.at("prev_lsf")), r.at("cond_coding").integer() != 0, farr<16>(r.at("lsf")));
    for (size_t k = 0; k < 17; ++k) ASSERT_EQ(res.qi[k], r.at("qi")[k].integer()) << n;
    for (size_t k = 0; k < 16; ++k) EXPECT_NEAR(res.qlsf[k], r.at("qlsf")[k].number(), 1e-4) << n;
  }
}

TEST(MlowLsfQuant, MatchesWasm) {
  MLOW_NEED_FIXTURE("wasm_lsf_quant.cbor.zst");
  const Cbor recs = fixtures::loadCbor("wasm_lsf_quant.cbor.zst");
  ASSERT_EQ(recs.size(), 330u);
  std::vector<float> previous(16, 0.0f);
  int conditional = 0;
  for (size_t i = 0; i < recs.size(); ++i) {
    const Cbor& r = recs[i];
    const bool cond = !std::holds_alternative<std::monostate>(r.at("cond").value);
    conditional += cond ? 1 : 0;
    const LsfQuantResult res = quantRecord(r, previous, cond, a2nlsf16(farr<17>(r.at("A"))));
    for (size_t k = 0; k < 17; ++k) ASSERT_EQ(res.qi[k], r.at("qi")[k].integer()) << i;
    const auto want = floats(r.at("qlsf"));
    for (size_t k = 0; k < 16; ++k) EXPECT_NEAR(res.qlsf[k], want[k], 1e-4) << i;
    previous = want;
  }
  EXPECT_EQ(conditional, 219);
}

// The decoder rebuilds the quantizer's envelope from the wire indices (smpl_lpc.rs).
TEST(MlowLsfQuant, DecoderReconstructsCQlsf) {
  MLOW_NEED_FIXTURE("lsf_quant_io.cbor.zst");
  const Cbor recs = fixtures::loadCbor("lsf_quant_io.cbor.zst");
  std::vector<float> prevNlsf;
  float worst = 0;
  for (const Cbor& r : recs.array()) {
    const LsfQuantResult res =
        quantRecord(r, floats(r.at("prev_lsf")), r.at("cond_coding").integer() != 0, farr<16>(r.at("lsf")));
    std::array<int, 16> stage2{};
    std::copy_n(res.qi.begin() + 1, 16, stage2.begin());
    const Nlsf rec = reconstructNlsf(static_cast<int>(r.at("voiced").integer()), 0, res.qi[0], stage2, prevNlsf);
    const auto want = floats(r.at("qlsf"));
    for (size_t k = 0; k < 16; ++k) worst = std::max(worst, std::fabs(rec[k] - want[k]));
    prevNlsf.assign(rec.begin(), rec.end());
  }
  EXPECT_LT(worst, 1e-3f);
}

// ---- smpl_celp ----

#include "voip/mlow/celp_search.h"

namespace {

// Independent of the production selection, so a shared defect cannot validate itself.
void referenceMaxiK(const float* x, int32_t* idx, int xLen, int k) {
  std::array<bool, 160> taken{};
  for (int d = 0; d < k; ++d) {
    float best = -std::numeric_limits<float>::max();
    int bi = 0;
    bool found = false;
    for (int i = 0; i < xLen; ++i)
      if (!taken[static_cast<size_t>(i)] && (!found || x[i] > best)) best = x[i], bi = i, found = true;
    taken[static_cast<size_t>(bi)] = true;
    idx[d] = bi;
  }
}

void checkMaxiK(const float* x, int len, int k) {
  std::array<int32_t, 8> want, got;
  want.fill(-123);
  got.fill(-123);
  referenceMaxiK(x, want.data(), len, k);
  celpGetMaxiK(x, got.data(), len, k);
  ASSERT_EQ(got, want) << "k=" << k << " len=" << len;
}

}  // namespace

TEST(MlowCelp, TopKMatchesSelectionForTiesAndNonFinite) {
  const float values[7] = {-1.0f, -0.0f, 0.0f, 1.0f, -INFINITY, INFINITY, NAN};
  for (int len = 1; len <= 4; ++len) {
    int total = 1;
    for (int i = 0; i < len; ++i) total *= 7;
    for (int key = 0; key < total; ++key) {
      std::array<float, 8> x;
      x.fill(INFINITY);
      for (int i = 0, k = key; i < len; ++i, k /= 7) x[static_cast<size_t>(i)] = values[k % 7];
      for (int k = 0; k <= 8; ++k) checkMaxiK(x.data(), len, k);
    }
  }
}

TEST(MlowCelp, DistributeFcbSurv) {
  std::array<int16_t, 40> s{};
  distributeFcbSurv(s, 1, 8);
  EXPECT_EQ(s[0], 1);
  distributeFcbSurv(s, 6, 12);
  int sum = 0;
  for (size_t i = 0; i < 6; ++i) {
    sum += s[i];
    EXPECT_LE(s[i], 4);
  }
  EXPECT_EQ(sum, 12);
  EXPECT_EQ(s[5], 1);
}

namespace {

std::vector<float> wave(size_t n, float step, float amp) {
  std::vector<float> v(n);
  for (size_t i = 0; i < n; ++i) v[i] = m::sinf(static_cast<float>(i) * step) * amp;
  return v;
}

}  // namespace

TEST(MlowCelp, EncodeUnvoicedRuns) {
  auto enc = std::make_unique<CelpEncoder>(false, 32, 80, 4);
  std::array<float, 17> predcoef{1.0f, -0.5f};
  std::vector<float> resp(32, 0.0f);
  resp[0] = 1.0f;
  const std::vector<int16_t> surv(40, 1);
  const auto out = enc->encodeSubframe(wave(80, 0.3f, 0.1f), predcoef, resp, std::vector<float>{0, 0, 0}, {1.0f, 1.0f},
                                       {8, 8}, surv);
  EXPECT_EQ(out.acbIdx[kCelpRateMain], -1);
  EXPECT_GE(out.nPulses[kCelpRateMain], 0);
}

TEST(MlowCelp, EncodeVoicedRuns) {
  for (const auto& [lag, survVal, maxP, step] :
       {std::tuple{60.0f, int16_t{2}, int16_t{6}, 0.2f}, std::tuple{55.5f, int16_t{1}, int16_t{4}, 0.17f}}) {
    auto enc = std::make_unique<CelpEncoder>(false, 32, 80, 4);
    const auto st = enc->acbState();
    for (size_t i = 0; i < st.size(); ++i) st[i] = m::sinf(static_cast<float>(i) * step);
    std::array<float, 17> predcoef{1.0f, -0.4f};
    std::vector<float> resp(32, 0.0f);
    resp[0] = 1.0f;
    const std::vector<int16_t> surv(40, survVal);
    const auto out = enc->encodeSubframe(wave(80, 0.25f, 0.2f), predcoef, resp, std::vector<float>{lag, lag, lag},
                                         {1.0f, 1.0f}, {maxP, maxP}, surv);
    EXPECT_GE(out.acbIdx[kCelpRateMain], 0) << lag;
  }
}
