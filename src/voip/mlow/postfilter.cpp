// Ports of whatsapp-rust wacore/src/voip/mlow/{smpl_harmcomb,smpl_harm_postfilter}.rs @ 0d1373a8
// (João Lucas de Oliveira Lopes, MIT).
#include "voip/mlow/postfilter.h"

#include <algorithm>
#include <cmath>
#include <numbers>

#include "voip/mlow/common.h"
#include "voip/mlow/math.h"

namespace wa::voip::mlow {
namespace {

// ---- HP postfilter (smpl_harmcomb.rs) ----

constexpr float kLoEmph = -0.995f;  // {1, -0.995}: AR1 de-emphasis, MA1 the companion pre-emphasis
constexpr float kHpPitchMaf = 0.1f;
constexpr float kHpPitchArf[2] = {0.608057355f, 0.070939485f};
constexpr float kHpPitchArr[2] = {-2.187380512f, 2.291030664f};
constexpr float kHpDefMaf = 0.1f;
constexpr float kHpDefArf[2] = {0.728508218f, 0.476039848f};
constexpr float kHpDefArr[2] = {-4.363803713f, 8.441854006f};
constexpr float kHpDefFcornerHz = 50.0f;
constexpr float kPi = 3.1415927410125f;
constexpr float kLagChangeThreshold = 1.25f;

float cosApprox(float x) { return 1.0f - 0.5f * x * x; }

// y[n] = in[n] - c1*y[n-1] - c2*y[n-2], 4-wide with precomputed powers (the reference's rounding).
void filtAr2(const float* in, int n, float c1, float c2, std::array<float, 2>& state, float* out) {
  float ytmp0 = state[1], ytmp1 = state[0];
  const float ar1 = -c1, ar2 = -c2;
  const float ar1_2 = ar1 * ar1, ar1_3 = ar1 * ar1_2, ar1_4 = ar1 * ar1_3;
  const float imp1 = ar1, imp2 = ar1_2 + ar2, imp3 = ar1_3 + 2.0f * ar1 * ar2;
  const float imp4 = ar1_4 + ar2 * ar2 + 3.0f * ar1_2 * ar2;
  const float ymp1 = ar2, ymp2 = ar2 * imp1, ymp3 = ar2 * imp2, ymp4 = ar2 * imp3;
  int nn = 0;
  for (; nn + 3 < n; nn += 4) {
    const float x0 = in[nn], x1 = in[nn + 1], x2 = in[nn + 2];
    out[nn + 2] = x2 + imp1 * x1 + imp2 * x0 + imp3 * ytmp1 + ymp3 * ytmp0;
    const float x3 = in[nn + 3];
    out[nn + 3] = x3 + imp1 * x2 + imp2 * x1 + imp3 * x0 + imp4 * ytmp1 + ymp4 * ytmp0;
    out[nn] = x0 + imp1 * ytmp1 + ymp1 * ytmp0;
    out[nn + 1] = x1 + imp1 * x0 + imp2 * ytmp1 + ymp2 * ytmp0;
    ytmp0 = out[nn + 2];
    ytmp1 = out[nn + 3];
  }
  for (; nn < n; ++nn) {
    out[nn] = in[nn] + ar1 * ytmp1 + ar2 * ytmp0;
    ytmp0 = ytmp1;
    ytmp1 = out[nn];
  }
  state[1] = ytmp0;
  state[0] = ytmp1;
}

// y[n] = x[n] - c1*y[n-1], 5-wide.
void filtAr1(const float* in, int n, float c1, float& state, float* out) {
  const float ar1 = -c1, ar1_2 = ar1 * ar1, ar1_3 = ar1 * ar1_2, ar1_4 = ar1 * ar1_3, ar1_5 = ar1 * ar1_4;
  float ytmp = state;
  int nn = 0;
  for (; nn + 4 < n; nn += 5) {
    const float x0 = in[nn], x1 = in[nn + 1], x2 = in[nn + 2], x3 = in[nn + 3], x4 = in[nn + 4];
    out[nn + 4] = x4 + ar1 * x3 + ar1_2 * x2 + ar1_3 * x1 + ar1_4 * x0 + ar1_5 * ytmp;
    out[nn] = x0 + ar1 * ytmp;
    out[nn + 1] = x1 + ar1 * x0 + ar1_2 * ytmp;
    out[nn + 2] = x2 + ar1 * x1 + ar1_2 * x0 + ar1_3 * ytmp;
    out[nn + 3] = x3 + ar1 * x2 + ar1_2 * x1 + ar1_3 * x0 + ar1_4 * ytmp;
    ytmp = out[nn + 4];
  }
  for (; nn < n; ++nn) {
    ytmp = in[nn] + ytmp * ar1;
    out[nn] = ytmp;
  }
  state = ytmp;
}

// y[n] = x[n] + c1*x[n-1].
void filtMa1(const float* in, int n, float c1, float& state, float* out) {
  const float prev = state;
  for (int i = n - 1; i >= 1; --i) out[i] = in[i] + c1 * in[i - 1];
  if (n > 0) {
    out[0] = in[0] + c1 * prev;
    state = in[n - 1];
  }
}

// The unity-DC comb biquad: AR resonance at 2*pi*arf*f, radius 1 + arr*f.
void calcHpCoefs(float maf, const float* arf, const float* arr, float f, std::array<float, 3>& ma,
                 std::array<float, 3>& ar) {
  ma = {1.0f, -2.0f * cosApprox(2.0f * kPi * maf * f), 1.0f};
  const float far = arf[0] * f + arf[1] * f * f, rar = arr[0] * f + arr[1] * f * f;
  ar = {1.0f, -2.0f * cosApprox(2.0f * kPi * far) * (1.0f + rar), 1.0f + (2.0f * rar + rar * rar)};
  const float sc = (1.0f - ar[1] + ar[2]) / (1.0f - ma[1] + ma[2]);
  for (float& c : ma) c *= sc;
}

void newCoefs(std::array<float, 3>& ma, std::array<float, 3>& ar, float lag) {
  if (lag > 0.0f) calcHpCoefs(kHpPitchMaf, kHpPitchArf, kHpPitchArr, 1.0f / lag, ma, ar);
  else calcHpCoefs(kHpDefMaf, kHpDefArf, kHpDefArr, std::clamp(kHpDefFcornerHz, 5.0f, 1500.0f) / 16000.0f, ma, ar);
}

// cos(omega)^2, omega accumulated by addition. powf(x, 2.0) is x * x in the Rust build (LLVM).
struct RampDn {
  std::array<float, kPostfFrameLen> v{};
  RampDn() {
    const float dOmega = kPi / (2.0f * (static_cast<float>(kPostfFrameLen) + 1.0f));
    float omega = dOmega;
    for (float& r : v) {
      const float c = m::cosf(omega);
      r = c * c;
      omega += dOmega;
    }
  }
};
const RampDn& rampDn() {
  static const RampDn r;  // ponytail: built on first use; constexpr once m::cosf is constexpr
  return r;
}

}  // namespace

void pfFir3(std::span<const float> in, const std::array<float, 3>& coef, std::array<float, 2>& state,
            std::span<float> out) noexcept {
  const size_t n = in.size();
  const float xm1 = state[0], xm2 = state[1];
  for (size_t i = 0; i < n; ++i) {
    const float p1 = i >= 1 ? in[i - 1] : xm1;
    const float p2 = i >= 2 ? in[i - 2] : i == 1 ? xm1 : xm2;
    out[i] = coef[0] * in[i] + coef[1] * p1 + coef[2] * p2;
  }
  if (n >= 2) {
    state[0] = in[n - 1];
    state[1] = in[n - 2];
  } else if (n == 1) {
    state[1] = xm1;
    state[0] = in[0];
  }
}

void hpCoefs(float fcornerHz, std::array<float, 3>& coefMa, std::array<float, 3>& coefAr) noexcept {
  calcHpCoefs(kHpDefMaf, kHpDefArf, kHpDefArr, std::clamp(fcornerHz, 5.0f, 1500.0f) / 16000.0f, coefMa, coefAr);
}

void filtArma2(std::span<const float> in, const std::array<float, 3>& coefMa, const std::array<float, 3>& coefAr,
               std::array<float, 4>& state, std::span<float> out) noexcept {
  std::array<float, 1920> tmp;  // n <= one packet
  const size_t n = std::min(in.size(), tmp.size());
  std::array<float, 2> ma = {state[0], state[1]};
  pfFir3(in.first(n), coefMa, ma, std::span(tmp).first(n));
  state[0] = ma[0];
  state[1] = ma[1];
  std::array<float, 2> ar = {state[2], state[3]};
  filtAr2(tmp.data(), static_cast<int>(n), coefAr[1], coefAr[2], ar, out.data());
  state[2] = ar[0];
  state[3] = ar[1];
}

void hpPostfilter(HpPostfilterState& st, std::span<const float> x, float lag, std::span<float> out) noexcept {
  const size_t n = std::min<size_t>(x.size(), kPostfFrameLen);
  const auto first = [n](auto& a) { return std::span(a).first(n); };
  std::array<float, kPostfFrameLen> sx{}, yOld{}, yTmp{}, dummy{};
  filtAr1(x.data(), static_cast<int>(n), kLoEmph, st.stateLoEmph1, sx.data());

  bool overlap = false;
  if (st.lagOld < 0.0f) {
    newCoefs(st.coefMa, st.coefAr, lag);
    st.lagOld = lag;
  } else if (lag > kLagChangeThreshold * st.lagOld || kLagChangeThreshold * lag < st.lagOld) {
    overlap = true;
    filtArma2(first(sx), st.coefMa, st.coefAr, st.stateHp, first(yOld));
    newCoefs(st.coefMa, st.coefAr, lag);
    st.lagOld = lag;
    filtArma2(first(st.xOld), st.coefMa, st.coefAr, st.stateHp, first(dummy));
  } else if (lag != st.lagOld) {
    newCoefs(st.coefMa, st.coefAr, lag);
    st.lagOld = lag;
  }
  std::copy_n(sx.begin(), n, st.xOld.begin());
  filtArma2(first(sx), st.coefMa, st.coefAr, st.stateHp, first(yTmp));
  if (overlap)
    for (size_t i = 0; i < n; ++i) yTmp[i] += (yOld[i] - yTmp[i]) * rampDn().v[i];
  filtMa1(yTmp.data(), static_cast<int>(n), kLoEmph, st.stateLoEmph2, out.data());
}

// ---- harmonic postfilter (smpl_harm_postfilter.rs) ----

namespace {

constexpr int kMinPitchLag = 32, kMaxPitchLag = 320;
constexpr int kFb = kHarmFbDelay, kLagSubfr = kHarmLagSubfrLen, kHarmDelay = kLagSubfr;
constexpr int kPitchNumSubframes = 8;
constexpr float kCutoffHz = 4000.0f, kNharmCutoff = 6.3f, kReductionFac = 0.0579f;
constexpr float kHarmPi = std::numbers::pi_v<float>;
constexpr int kLpFiltRes = 2500;
constexpr int kNumLpFilt = kLpFiltRes / 80 - kLpFiltRes / kMaxPitchLag + 1;

int lagToFiltIx(int lag) { return kLpFiltRes / std::max(lag + 30, 80) - kLpFiltRes / kMaxPitchLag; }

using Kernel = std::array<float, 2 * kFb + 1>;

struct HarmTables {
  std::array<Kernel, kNumLpFilt> lp{};
  HarmTables() {
    // The Rust build folds these cos calls at compile time: cos in double, rounded once.
    std::array<float, kFb> filtWin{};
    const float dOmega = (0.5f * kHarmPi) / (static_cast<float>(kFb) + 1.0f);
    float omega = dOmega;
    for (int i = 0; i < kFb; ++i) {
      filtWin[static_cast<size_t>(i)] =
          static_cast<float>(m::cos(static_cast<double>(omega))) / (static_cast<float>(i) + 1.0f);
      omega += dOmega;
    }
    int ixPrev = -1;
    for (int lag = kMinPitchLag; lag <= kMaxPitchLag; ++lag) {
      const int ix = lagToFiltIx(lag);
      if (ix == ixPrev) continue;
      const float omega0 = 2.0f * kHarmPi / static_cast<float>(lag);
      Kernel& blp = lp[static_cast<size_t>(ix)];
      const float omegaC = rustMin(omega0 * kNharmCutoff, kCutoffHz / 16000.0f * kHarmPi);
      float sumB = 0.0f, omegaCSum = omegaC;
      for (int i = 0; i < kFb; ++i) {
        const float b = filtWin[static_cast<size_t>(i)] * m::sinf(omegaCSum);
        omegaCSum += omegaC;
        blp[static_cast<size_t>(kFb + i + 1)] = b;
        blp[static_cast<size_t>(kFb - i - 1)] = b;
        sumB += 2.0f * b;
      }
      blp[kFb] = omegaC;
      sumB += omegaC;
      const float sc = 1.0f / sumB;
      for (float& v : blp) v *= sc;
      ixPrev = ix;
    }
  }
};
const HarmTables& harmTables() {
  static const HarmTables t;
  return t;
}

float dotProd(const float* a, const float* b, int l) {
  float r = 0.0f;
  for (int i = 0; i < l; ++i) r += a[i] * b[i];
  return r;
}
float nrg(const float* x, int n) {
  float r = 0.0f;
  for (int i = 0; i < n; ++i) r += x[i] * x[i];
  return r;
}

// The 17-tap symmetric MA over buf, with 16 samples of history before xBase.
void filtMa16Sym(const float* buf, int xBase, int n, const Kernel& coef, float* out) {
  for (int nn = 0; nn < n; ++nn) {
    const int c = xBase + nn;
    float res = buf[c - 8] * coef[8];
    for (int i = 0; i < 8; ++i) res += coef[static_cast<size_t>(i)] * (buf[c - i] + buf[c - 16 + i]);
    out[nn] = res;
  }
}

// One 40-sample lag block. out[outOff..] is scratch and result; the result feeds back into comb.
void harmCore(HarmPostfilterState& st, int combX, int futureSamples, int lag, float* diff, int diffBase, float* out,
              int outOff, int l, float fbStrength, HarmTuning tuning) {
  float* comb = st.stateComb.data();
  float xy = 0.0f;
  if (lag > 0) {
    const int lookforward = l + lag - futureSamples;
    if (lookforward > 0) {
      const int l2 = std::max(l - lookforward, 0);
      for (int i = 0; i < l2; ++i) out[outOff + i] = comb[combX + i - lag] + comb[combX + i + lag];
      for (int i = 0; i < l - l2; ++i) out[outOff + l2 + i] = comb[combX + l2 + i - lag] + comb[combX + l2 + i];
    } else {
      for (int i = 0; i < l; ++i) out[outOff + i] = comb[combX + i - lag] + comb[combX + i + lag];
    }
    xy = dotProd(comb + combX, out + outOff, l);
  }
  if (lag > 0 && xy > 0.0f) {
    const float xx = nrg(comb + combX, l), yy = 0.25f * nrg(out + outOff, l);
    float strength = 0.5f * xy / rustMax(yy, xx);
    const float highLagReduction = 1.0f - kReductionFac * (static_cast<float>(lag - kMinPitchLag) /
                                                           static_cast<float>(kMaxPitchLag - kMinPitchLag));
    strength = strength * highLagReduction * tuning.strength;
    for (int i = 0; i < l; ++i) out[outOff + i] *= 0.5f * strength;
    for (int i = 0; i < l; ++i) diff[diffBase + i] = out[outOff + i] + (-strength) * comb[combX + i];
    const Kernel& kernel = harmTables().lp[static_cast<size_t>(lagToFiltIx(lag))];
    for (size_t k = 0; k < kernel.size(); ++k) st.lpcoefs[k] = kernel[k] * fbStrength;
    std::array<float, kLagSubfr> yh{};
    filtMa16Sym(diff, diffBase, l, st.lpcoefs, yh.data());
    for (int i = 0; i < l; ++i) out[outOff + i] = yh[static_cast<size_t>(i)] + comb[combX - kFb + i];
    st.prevDidFilter = 1;
    return;
  }
  std::fill_n(diff + diffBase, kLagSubfr, 0.0f);
  if (st.prevDidFilter != 0) {
    // The previous filter's zero-input response over 2*FB samples, then the plain delayed comb.
    std::array<float, 2 * kFb> yh{};
    filtMa16Sym(diff, diffBase, 2 * kFb, st.lpcoefs, yh.data());
    for (int i = 0; i < 2 * kFb; ++i) out[outOff + i] = yh[static_cast<size_t>(i)] + comb[combX - kFb + i];
    for (int i = 2 * kFb; i < l; ++i) out[outOff + i] = comb[combX + kFb + i - 2 * kFb];
  } else {
    for (int i = 0; i < l; ++i) out[outOff + i] = comb[combX - kFb + i];
  }
  st.prevDidFilter = 0;
}

}  // namespace

void harmPostfilter(HarmPostfilterState& st, std::span<float> x, std::span<const float> lags, float normalizedBitrate,
                    HarmTuning tuning) noexcept {
  const int nLags = static_cast<int>(std::min<size_t>(lags.size(), 48));
  const int xLen = std::min(static_cast<int>(x.size()), nLags * kLagSubfr);
  constexpr int kDiffPrefix = 2 * kFb;
  std::array<float, kPostfFrameLen + kDiffPrefix> diff{};
  int lag = st.prevLag;
  const int combCur = kMaxPitchLag + kHarmDelay;
  std::copy_n(x.begin(), xLen, st.stateComb.begin() + combCur);
  const float fbStrength = 1.0f - tuning.feedback * normalizedBitrate;
  int offset1 = 0;
  for (int lagCtr = 0; lagCtr < nLags;) {
    int offset2 = 0;
    std::copy(st.state1.begin(), st.state1.end(), diff.begin() + kDiffPrefix - 16);
    const int end = std::min(lagCtr + kPitchNumSubframes, nLags);
    for (; lagCtr < end; ++lagCtr) {
      harmCore(st, kMaxPitchLag + offset1, kHarmDelay + xLen - offset1, lag, diff.data(), kDiffPrefix + offset2,
               x.data(), offset1, kLagSubfr, fbStrength, tuning);
      offset1 += kLagSubfr;
      offset2 += kLagSubfr;
      lag = rustCastI32(std::round(lags[static_cast<size_t>(lagCtr)]));
    }
    std::copy_n(diff.begin() + kDiffPrefix + offset2 - 16, 16, st.state1.begin());
  }
  st.prevLag = lag;
  std::copy_n(st.stateComb.begin() + xLen, combCur, st.stateComb.begin());
}

}  // namespace wa::voip::mlow
