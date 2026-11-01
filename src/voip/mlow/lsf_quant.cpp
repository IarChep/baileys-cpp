// Port of whatsapp-rust wacore/src/voip/mlow/smpl_lsf_quant.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
#include "voip/mlow/lsf_quant.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <numbers>

#include "voip/mlow/common.h"
#include "voip/mlow/math.h"
#include "voip/mlow/tables.h"

namespace wa::voip::mlow {
namespace {

constexpr int kOrder = kLpcOrder, kCentroids = tables::kLsfCentroids;
constexpr float kQstepCondMult = 0.9f;
constexpr float kPi = std::numbers::pi_v<float>;
using Mat = float[kOrder][kOrder];

float dot(const float* a, const float* b) {
  float s = 0.0f;
  for (int i = 0; i < kOrder; ++i) s += a[i] * b[i];
  return s;
}

// y[i] = sum_j c[j][i] * x[j], j = 0 first.
void matMultTransp(const Mat& c, const float* x, float* y) {
  float t[kOrder];
  for (int i = 0; i < kOrder; ++i) t[i] = c[0][i] * x[0];
  for (int j = 1; j < kOrder; ++j)
    for (int i = 0; i < kOrder; ++i) t[i] += c[j][i] * x[j];
  std::copy_n(t, kOrder, y);
}

// The k largest, lowest index among equals; slots past the candidates get 0.
void getMaxiK(const float* x, int n, int* idx, int k) {
  bool used[kCentroids + 1] = {};
  for (int s = 0; s < k; ++s) {
    int bi = -1;
    float bv = -std::numeric_limits<float>::infinity();
    for (int i = 0; i < n; ++i)
      if (!used[i] && x[i] > bv) bv = x[i], bi = i;
    if (bi < 0) {
      idx[s] = 0;
    } else {
      used[bi] = true;
      idx[s] = bi;
    }
  }
}

// The inverse spectral envelope at each LSF, normalized to its minimum (SMPL_USE_SPEC_LSW_WEIGHT).
Nlsf weightsSpectral(const Lpc& a, const Nlsf& lsf) {
  Nlsf w{};
  for (size_t i = 0; i < kOrder; ++i) {
    float eIm = 0, eRe = 0;
    m::sincosf(lsf[i], eIm, eRe);
    float accRe = 1.0f, accIm = 0.0f, epRe = eRe, epIm = eIm;
    for (size_t j = 1; j < kOrder; ++j) {
      accRe += epRe * a[j];
      accIm -= epIm * a[j];
      const float nr = epRe * eRe - epIm * eIm, ni = epRe * eIm + epIm * eRe;
      epRe = nr;
      epIm = ni;
    }
    accRe += epRe * a[kOrder];
    accIm -= epIm * a[kOrder];
    w[i] = accRe * accRe + accIm * accIm;
  }
  float mn = w[0];
  for (size_t i = 1; i < kOrder; ++i)
    if (w[i] < mn) mn = w[i];
  const float scale = 1.0f / mn;
  for (float& v : w) v = 1.0f / std::sqrt(v * scale);
  return w;
}

// Push the LSFs apart until every spacing clears minDist.
void minDistance(Nlsf& lsf, const float* minDist) {
  constexpr int n = kOrder;
  float d[n + 1];
  d[0] = lsf[0] - minDist[0];
  for (int i = 1; i < n; ++i) d[i] = (lsf[static_cast<size_t>(i)] - lsf[static_cast<size_t>(i - 1)]) - minDist[i];
  d[n] = (kPi - lsf[n - 1]) - minDist[n];
  const auto findMin = [&](float& m, int& mi) {
    m = d[0];
    mi = 0;
    for (int i = 1; i <= n; ++i)
      if (d[i] < m) m = d[i], mi = i;
  };
  float dm = 0;
  int mi = 0;
  findMin(dm, mi);
  if (dm > 0.0f) return;
  for (int k = 0; k < 1000; ++k) {
    float delta = static_cast<float>(k) * 1.0e-6f - dm;
    d[mi] += delta;
    if (mi == 0) {
      d[1] -= delta;
    } else if (mi == n) {
      d[n - 1] -= delta;
    } else {
      delta *= 0.5f;
      d[mi - 1] -= delta;
      d[mi + 1] -= delta;
    }
    findMin(dm, mi);
    if (dm >= 0.0f) {
      lsf[0] = d[0] + minDist[0];
      for (int i = 1; i < n; ++i) lsf[static_cast<size_t>(i)] = lsf[static_cast<size_t>(i - 1)] + (d[i] + minDist[i]);
      return;
    }
  }
}

struct Cond {
  float cbhalf[kOrder], cbCinv[kOrder];
  Mat we, wie;
};

LsfQuantResult quantCore(const Lpc& a, const Nlsf& lsf, int voiced, int lowRate, const Cond* cond, float rdWAdj,
                         int surv) {
  const tables::Lsf& t = tables::lsf();
  const float* minDist = t.minDist[voiced == 1 ? 1 : 0];
  const Nlsf wlsf = weightsSpectral(a, lsf);
  const float qstep = t.qstep[voiced][lowRate], qstepCond = qstep * kQstepCondMult;
  surv = std::clamp(surv, 1, kCentroids + 1);

  // VQ_temp: the Mahalanobis shortlist.
  float err[kCentroids + 1];
  float tmp[kOrder];
  for (int s = 0; s < kCentroids; ++s) {
    for (int i = 0; i < kOrder; ++i) tmp[i] = t.cbhalf[voiced][s][i] - lsf[static_cast<size_t>(i)];
    err[s] = -dot(tmp, t.cbCinv[voiced][s]);
  }
  int nCentroids = kCentroids;
  if (cond != nullptr) {
    for (int i = 0; i < kOrder; ++i) tmp[i] = cond->cbhalf[i] - lsf[static_cast<size_t>(i)];
    err[kCentroids] = -dot(tmp, cond->cbCinv);
    ++nCentroids;
  }
  int qim1[kCentroids + 1] = {};
  getMaxiK(err, nCentroids, qim1, surv);

  float rdBest = std::numeric_limits<float>::max();
  LsfQuantResult out;
  for (int s1 = 0; s1 < surv; ++s1) {
    const int qi1 = qim1[s1];
    const bool isCond = qi1 == kCentroids;
    if (isCond && cond == nullptr) continue;  // unreachable: the shortlist only has 16 then
    Nlsf lsfq1{};
    for (size_t i = 0; i < kOrder; ++i) lsfq1[i] = (isCond ? cond->cbhalf[i] : t.cbhalf[voiced][qi1][i]) * 2.0f;
    float qerr0[kOrder], qerr[kOrder];
    for (size_t i = 0; i < kOrder; ++i) qerr0[i] = lsf[i] - lsfq1[i];
    const Mat& wie = isCond ? cond->wie : t.wie[voiced][qi1];
    matMultTransp(wie, qerr0, qerr);
    const float invQstep = 1.0f / (!isCond ? qstep : qstepCond);
    for (float& q : qerr) q *= invQstep;
    float bits = cond == nullptr ? t.bits[voiced][qi1] : t.bitsCond[voiced][qi1];

    int alt[kOrder], qi2[kOrder];
    float absQerr[kOrder], qres[kOrder];
    for (int i = 0; i < kOrder; ++i) {
      const int mn = t.minQi[voiced][lowRate][qi1][i], mx = t.maxQi[voiced][lowRate][qi1][i];
      int q = std::max(std::min(rustCastI32(std::round(qerr[i])), mx), mn);
      qerr[i] -= static_cast<float>(q);
      alt[i] = qerr[i] > 0.0f ? 1 : qerr[i] == 0.0f ? 0 : -1;
      absQerr[i] = (q == mx && alt[i] > 0) || (q == mn && alt[i] < 0) ? -1.0f : std::fabs(qerr[i]);
      q -= mn;
      bits += t.levelBits(voiced, lowRate, qi1, i)[static_cast<size_t>(q)];
      qres[i] = t.levels(voiced, lowRate, qi1, i)[static_cast<size_t>(q)];
      qi2[i] = q;
    }
    int iAlt[kOrder] = {};
    getMaxiK(absQerr, kOrder, iAlt, std::min(surv, kOrder));

    const Mat& we = isCond ? cond->we : t.we[voiced][qi1];
    Nlsf lsfq{};
    matMultTransp(we, qres, lsfq.data());
    for (size_t i = 0; i < kOrder; ++i) lsfq[i] += lsfq1[i];

    // Each refinement flips one coefficient relative to the fixed base, undoing the previous flip.
    const int surv2 = surv - s1;
    int indChgd = -1;
    const float bitsOrig = bits;
    const Nlsf base = lsfq;
    float curBits = bits;
    for (int s2 = 0; s2 < surv2; ++s2) {
      minDistance(lsfq, minDist);
      float w = 0.0f;
      for (size_t k = 0; k < kOrder; ++k) {
        const float e = lsf[k] - lsfq[k];
        w += wlsf[k] * e * e;
      }
      const float rd = 0.5f * static_cast<float>(kOrder) * m::log2f(w) * rdWAdj + curBits;
      if (rd < rdBest) {
        rdBest = rd;
        out.qi[0] = qi1;
        std::copy_n(qi2, kOrder, out.qi.begin() + 1);
        out.qlsf = lsfq;
      }
      if (s2 == surv2 - 1 || s2 >= kOrder || absQerr[iAlt[s2]] < 0.25f) break;
      if (s2 > 0) qi2[indChgd] -= alt[indChgd];
      indChgd = iAlt[s2];
      const int ic = indChgd;
      const int qOld = qi2[ic];
      qi2[ic] += alt[ic];
      const int qNew = qi2[ic];
      const auto lv = t.levels(voiced, lowRate, qi1, ic);
      const auto lb = t.levelBits(voiced, lowRate, qi1, ic);
      const float qlvlsDiff = lv[static_cast<size_t>(qNew)] - lv[static_cast<size_t>(qOld)];
      for (size_t i = 0; i < kOrder; ++i) lsfq[i] = base[i] + qlvlsDiff * we[ic][i];
      curBits = bitsOrig + lb[static_cast<size_t>(qNew)] - lb[static_cast<size_t>(qOld)];
    }
  }
  return out;
}

}  // namespace

Nlsf lsfWeightsLaroia(const Nlsf& lsf) noexcept {
  constexpr float kMinDist = 1e-3f;
  float inv[kOrder + 1];
  inv[0] = 1.0f / rustMax(lsf[0], kMinDist);
  for (size_t i = 1; i < kOrder; ++i) inv[i] = 1.0f / rustMax(lsf[i] - lsf[i - 1], kMinDist);
  inv[kOrder] = 1.0f / rustMax(kPi - lsf[kOrder - 1], kMinDist);
  Nlsf w{};
  for (size_t i = 0; i < kOrder; ++i) w[i] = inv[i] + inv[i + 1];
  return w;
}

LsfQuantResult lsfQuant(const Lpc& a, const Nlsf& nlsf, int voiced, int lowRate, float rdWAdj, int surv) noexcept {
  return quantCore(a, nlsf, voiced, lowRate, nullptr, rdWAdj, surv);
}

LsfQuantResult lsfQuantCond(const Lpc& a, const Nlsf& nlsf, std::span<const float> lsfqPrev, int voiced, int lowRate,
                            float rdWAdj, int surv) noexcept {
  const tables::Lsf& t = tables::lsf();
  const float* mean = t.mean[voiced == 1 ? 1 : 0];
  const float reg = t.regCond[voiced];
  Nlsf prev{};
  Cond c{};
  for (size_t i = 0; i < kOrder; ++i) {
    prev[i] = lsfqPrev[i] + reg * (mean[i] - lsfqPrev[i]);
    c.cbhalf[i] = 0.5f * prev[i];
  }
  matMultTransp(t.cInv[voiced], prev.data(), c.cbCinv);
  // we = rot / sqrt(laroia), wie = rot * sqrt(laroia), of the regularized previous LSF.
  Nlsf w = lsfWeightsLaroia(prev);
  for (float& v : w) v = std::sqrt(v);
  Nlsf winv{};
  for (size_t i = 0; i < kOrder; ++i) winv[i] = 1.0f / w[i];
  const Mat& rot = t.rotcond[voiced][lowRate];
  for (size_t i = 0; i < kOrder; ++i)
    for (size_t j = 0; j < kOrder; ++j) {
      c.we[i][j] = rot[i][j] * winv[j];
      c.wie[j][i] = rot[i][j] * w[j];
    }
  return quantCore(a, nlsf, voiced, lowRate, &c, rdWAdj, surv);
}

}  // namespace wa::voip::mlow
