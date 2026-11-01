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

}  // namespace wa::voip::mlow
