// Port of whatsapp-rust wacore/src/voip/mlow/smpl_synth.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
#include "voip/mlow/synthesis.h"

#include <algorithm>
#include <bit>
#include <cmath>

#include "voip/mlow/common.h"
#include "voip/mlow/math.h"
#include "voip/mlow/tables.h"

namespace wa::voip::mlow {
namespace {

constexpr float kNlsfWeightWMax = 999.9999f, kNlsfWeightEps = 0.0009999999f;
constexpr float kPiF32 = 3.1415927410125f;
constexpr int kStabilizeMaxLoops = 1000;
constexpr float kStabilizeEps = 9.5367431640625e-07f;
constexpr int kFracStateLen = 728;

// The 16-tap symmetric fractional-delay FIR (WASM 0xe8780).
constexpr float kFir16[16] = {
    -0.000006392598606907995f, 0.00011064113641623408f, -0.0009153038263320923f, 0.0048477197997272015f,
    -0.018698347732424736f,    0.05759090930223465f,    -0.15997476875782013f,   0.617045521736145f,
    0.6170454621315002f,       -0.15997475385665894f,   0.05759090557694435f,    -0.018698347732424736f,
    0.0048477197997272015f,    -0.0009153038263320923f, 0.00011064114369219169f, -0.0000063925981521606445f};

// silk_NLSF_VQ_weights_laroia.
void laroiaWeights(const Nlsf& nlsf, Nlsf& out) {
  std::array<float, kLpcOrder + 1> inv{};
  const auto clamp = [](float gap) { return gap > kNlsfWeightEps ? 1.0f / gap : kNlsfWeightWMax; };
  inv[0] = clamp(nlsf[0]);
  float prev = nlsf[0];
  for (size_t k = 1; k < kLpcOrder; ++k) {
    inv[k] = clamp(nlsf[k] - prev);
    prev = nlsf[k];
  }
  inv[kLpcOrder] = clamp(kPiF32 - nlsf[kLpcOrder - 1]);
  for (size_t k = 0; k < kLpcOrder; ++k) out[k] = inv[k] + inv[k + 1];
}

// silk_NLSF_stabilize in the margin domain.
void stabilize(Nlsf& nlsf, const float* minSpacing) {
  constexpr size_t L = kLpcOrder;
  std::array<float, L + 1> marg{};
  marg[0] = nlsf[0] - minSpacing[0];
  for (size_t i = 1; i < L; ++i) marg[i] = nlsf[i] - nlsf[i - 1] - minSpacing[i];
  marg[L] = kPiF32 - nlsf[L - 1] - minSpacing[L];
  const auto argmin = [&](float& m, size_t& idx) {
    m = marg[0];
    idx = 0;
    for (size_t i = 1; i <= L; ++i)
      if (marg[i] < m) m = marg[i], idx = i;
  };
  float min = 0;
  size_t sel = 0;
  argmin(min, sel);
  for (int loop = 0; min < 0.0f;) {
    const float d = static_cast<float>(loop) * kStabilizeEps - min;
    if (sel == 0) {
      marg[0] += d;
      marg[1] -= d;
    } else if (sel == L) {
      marg[L] += d;
      marg[L - 1] -= d;
    } else {
      marg[sel] += d;
      const float half = d * 0.5f;
      marg[sel - 1] -= half;
      marg[sel + 1] -= half;
    }
    argmin(min, sel);
    if (min < 0.0f && ++loop == kStabilizeMaxLoops) break;
  }
  nlsf[0] = minSpacing[0] + marg[0];
  float run = nlsf[0];
  for (size_t i = 1; i < L; ++i) {
    run = run + marg[i] + minSpacing[i];
    nlsf[i] = run;
  }
}

void nlsfPoly(double* out, const double* cosv, int half, int parity) {
  out[0] = 1.0;
  out[1] = -2.0 * cosv[parity];
  for (int k = 1; k < half; ++k) {
    const double c = -2.0 * cosv[2 * k + parity];
    out[k + 1] = 2.0 * out[k - 1] + c * out[k];
    for (int n = k; n > 1; --n) out[n] += out[n - 2] + c * out[n - 1];
    out[1] += c;
  }
}

float floorF32(float x) {
  int32_t i = rustCastI32(x);
  if (static_cast<float>(i) > x) --i;
  return static_cast<float>(i);
}

// func 3507: the 8-tap symmetric FIR16, in place (in == out in the WASM: later reads see writes).
void fir8(float* sig, int inBase, int outBase, int cnt) {
  for (int jj = 0; jj < cnt; ++jj) {
    float acc = 0;
    for (int i = 0; i < 8; ++i) acc += (sig[inBase + jj + i] + sig[inBase + jj + 15 - i]) * kFir16[i];
    sig[outBase + jj] = acc;
  }
}

// func 3523: fractional LTP + interpolation; writes two 40-sample regions per subframe.
void fracLtp(const float* lag, int numSubfr, float* sig, int sigEnd, int stateLen, float* out) {
  int lb = sigEnd - (40 * numSubfr - stateLen);
  for (int sf = 0; sf < numSubfr; ++sf) {
    const int intLag = rustCastI32(floorF32(lag[sf]));
    if (static_cast<float>(intLag) == lag[sf]) {
      for (int k = 0; k < 40; ++k) sig[lb + k] = sig[lb + k - intLag];
      for (int k = 0; k < 40; ++k) {
        out[sf * 40 + k] = sig[lb + k];
        out[(numSubfr + sf) * 40 + k] = sig[lb + k - intLag - 1] + sig[lb + k - intLag + 1];
      }
    } else {
      const int b = (numSubfr + sf) * 40;
      for (int k = 0; k < 40; ++k) out[b + k] = sig[lb - intLag - 1 + k] + sig[lb - intLag + 1 + k];
      float l10 = 0;
      for (int j = 0; j < 16; ++j) l10 += sig[lb - 9 - intLag + j] * kFir16[j];
      fir8(sig, lb - intLag - 8, lb, 40);
      float l11 = 0;
      for (int j = 0; j < 16; ++j) l11 += sig[lb + 32 - intLag + j] * kFir16[j];
      for (int k = 0; k < 40; ++k) out[sf * 40 + k] = sig[lb + k];
      out[b] = l10 + sig[lb + 1];
      for (int k = 0; k < 38; ++k) out[b + 1 + k] = sig[lb + k] + sig[lb + 2 + k];
      out[b + 39] = l11 + sig[lb + 38];
    }
    lb += 40;
  }
}

// func 3522: the per-subframe LTP gain apply.
void excGainApply(int subLen, const float* in, FrameSynth::ExcGain& st, float* out, float gain) {
  if (gain != 0.0f) {
    const float s5 = st.s1, s6 = (s5 + s5) + st.s0, d = st.s0 - s5;
    const float absD = std::fabs(d), absS6 = std::fabs(s6);
    float mn = absD + gain;
    if (absS6 < mn) mn = absS6;
    const float t = d * mn / (absD + 1e-12f);
    st.s1 = (s6 - t) / 3.0f;
    st.s0 = (2.0f * t + s6) / 3.0f;
  }
  if (subLen == 0) return;
  for (int n = 0; n < subLen; ++n) out[n] = st.s0 * in[n];
  for (int n = 0; n < subLen; ++n) out[n] += st.s1 * in[subLen + n];
}

// func 3503: order-16 LPC synthesis in double; state holds the previous 16 outputs.
void lpcSynthesis(std::span<const float> ex, const Lpc& a, std::span<float> out, std::array<float, kLpcOrder>& state) {
  constexpr size_t order = kLpcOrder;
  for (size_t n = 0; n < ex.size(); ++n) {
    double acc = ex[n];
    for (size_t j = 1; j <= order; ++j) {
      const double prev = n >= j ? out[n - j] : state[order + n - j];
      acc -= static_cast<double>(a[j]) * prev;
    }
    out[n] = static_cast<float>(acc);
  }
  if (out.size() >= order) std::copy(out.end() - order, out.end(), state.begin());
}

}  // namespace

Nlsf reconstructNlsf(int stage1, int config, int grid, const std::array<int, 16>& stage2,
                     std::span<const float> prevNlsf) noexcept {
  const tables::Lsf& t = tables::lsf();
  Nlsf resid{}, out{};
  for (int k = 0; k < kLpcOrder; ++k) {
    const auto val = t.levels(stage1, config, grid, k);
    const int sym = stage2[static_cast<size_t>(k)];
    if (sym >= 0 && static_cast<size_t>(sym) < val.size())
      resid[static_cast<size_t>(k)] = val[static_cast<size_t>(sym)];
  }
  const float* minSpacing = t.minDist[1 - stage1];
  if (grid == 16) {
    // Interpolate between prevNlsf and the (inverted) grid-16 base table.
    Nlsf base{}, w{};
    const float* baseTbl = t.mean[stage1];  // grid16_w[1 - stage1] = mean[stage1]
    const float alpha = t.regCond[stage1];
    for (size_t k = 0; k < kLpcOrder; ++k) {
      const float pv = k < prevNlsf.size() ? prevNlsf[k] : 0.0f;
      base[k] = pv + alpha * (baseTbl[k] - pv);
    }
    laroiaWeights(base, w);
    for (float& wk : w) wk = static_cast<float>(std::sqrt(static_cast<double>(wk)));
    // decorr[r] = sum_c mat[c][r] * resid[c], mat = rotcond[stage1][config], c = 0 first.
    const auto& mat = t.rotcond[stage1][config];
    Nlsf decorr{};
    for (size_t r = 0; r < kLpcOrder; ++r) decorr[r] = resid[0] * mat[0][r];
    for (size_t c = 1; c < kLpcOrder; ++c)
      for (size_t r = 0; r < kLpcOrder; ++r) decorr[r] += mat[c][r] * resid[c];
    for (size_t k = 0; k < kLpcOrder; ++k) out[k] = base[k] + decorr[k] / w[k];
    stabilize(out, minSpacing);
    return out;
  }
  // grid < 16: NLSF[r] = 2 * centroid[r] + sum_c mat[c][r] * resid[c].
  const float* cent = t.cbhalf[stage1][grid];
  const auto& mat = t.we[stage1][grid];
  for (size_t r = 0; r < kLpcOrder; ++r) {
    float acc = 2.0f * cent[r];
    for (size_t c = 0; c < kLpcOrder; ++c) acc += mat[c][r] * resid[c];
    out[r] = acc;
  }
  stabilize(out, minSpacing);
  return out;
}

Lpc nlsf2a(const Nlsf& nlsf) noexcept {
  constexpr int order = kLpcOrder, half = order / 2;
  double cosv[order], p[half + 1], q[half + 1];
  for (int i = 0; i < order; ++i) cosv[i] = m::cos(static_cast<double>(nlsf[static_cast<size_t>(i)]));
  nlsfPoly(p, cosv, half, 0);
  nlsfPoly(q, cosv, half, 1);
  Lpc a{};
  a[0] = 1.0f;
  for (int k = 0; k < half; ++k) {
    const double pt = p[k + 1] + p[k], qt = q[k + 1] - q[k];
    a[static_cast<size_t>(k + 1)] = static_cast<float>(0.5 * (pt + qt));
    a[static_cast<size_t>(order - k)] = static_cast<float>(0.5 * (pt - qt));
  }
  return a;
}

double gainLin(int gainQ) noexcept {
  const float y = static_cast<float>(gainQ) * 6.103515625e-05f * 0.10000000149011612f * 27749388.0f + 1064866816.0f;
  const int32_t i = y < 2147483648.0f && y > -2147483648.0f ? rustCastI32(y) : INT32_MIN;
  float f = std::bit_cast<float>(static_cast<uint32_t>(i)) - 3.1622775509276835e-09f;
  if (f < 0.0f) f = 0.0f;
  return f;
}

float ltpFracGain(double normGain) noexcept {
  return static_cast<float>(normGain) * -0.16999998688697815f + 0.3499999940395355f;
}

void synthInternalFrame(FrameSynth& st, int stage1, int config, int grid, const std::array<int, 16>& stage2,
                        std::span<const float> prevNlsf, std::span<const int32_t, kIntfLen> pulses,
                        const std::array<int, 4>& gainQ, const PitchSynth& pitch, std::span<float, kIntfLen> out,
                        Nlsf& nlsf) noexcept {
  nlsf = reconstructNlsf(stage1, config, grid, stage2, prevNlsf);
  const Lpc a = nlsf2a(nlsf);
  std::array<float, kIntfLen> ex{};
  for (size_t n = 0; n < kIntfLen; ++n)
    ex[n] = static_cast<float>(pulses[n] * (gainLin(gainQ[n / kSubfrLen]) * kSubfrLen));
  float* hist = st.ltpHist.data();
  if (pitch.voiced) {
    constexpr float kGLtp = 0.949999988079071f;
    const float gainFrac = ltpFracGain(pitch.normGain);
    std::array<float, kSubfrLen> predOut{};
    st.gst = {};
    for (int sf = 0; sf < kNumSubfr; ++sf) {
      const auto lagF = static_cast<float>(pitch.lagSubfr[static_cast<size_t>(sf)]);
      const int intLag = rustCastI32(lagF);
      const int exBase = sf * kSubfrLen;
      if (intLag <= 0) {
        std::copy_n(ex.begin() + exBase, kSubfrLen, hist + kLtpHist + exBase);
        continue;
      }
      const int histPos = kLtpHist + exBase;
      if (intLag < kSubfrLen)
        for (int n = intLag; n < kSubfrLen; ++n)
          ex[static_cast<size_t>(exBase + n)] += kGLtp * ex[static_cast<size_t>(exBase + n - intLag)];
      // smpl_ltp_subframe_pred: func 3523 + func 3522.
      std::array<float, 2 * 2 * 40> fracOut{};
      const float lags[2] = {lagF, lagF};
      fracLtp(lags, 2, hist, histPos - 648, kFracStateLen, fracOut.data());
      excGainApply(kSubfrLen, fracOut.data(), st.gst, predOut.data(), gainFrac);
      for (int n = 0; n < kSubfrLen; ++n) ex[static_cast<size_t>(exBase + n)] += predOut[static_cast<size_t>(n)];
      std::copy_n(ex.begin() + exBase, kSubfrLen, hist + histPos);
    }
  } else {
    std::copy(ex.begin(), ex.end(), hist + kLtpHist);
  }
  lpcSynthesis(ex, a, out, st.lpcState);
  // Roll the history forward one internal frame; clear the forward margin.
  std::copy(hist + kIntfLen, hist + kLtpHist + kIntfLen, hist);
  std::fill(st.ltpHist.begin() + kLtpHist + kIntfLen, st.ltpHist.end(), 0.0f);
}

}  // namespace wa::voip::mlow
