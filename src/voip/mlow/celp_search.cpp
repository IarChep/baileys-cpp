// Port of whatsapp-rust wacore/src/voip/mlow/smpl_celp.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
#include "voip/mlow/celp_search.h"

#include <algorithm>
#include <cmath>
#include <limits>

#include "utils/wrapping.h"
#include "voip/mlow/common.h"
#include "voip/mlow/math.h"
#include "voip/mlow/tables.h"

namespace wa::voip::mlow {
namespace {

constexpr float kPi = 3.1415926535897f;
constexpr int kMaxSf = kCelpMaxSfLen, kMaxLResp = kCelpMaxLResp, kPercRespLenDefault = 32, kOrder = 16;
constexpr int kInterpolDelay = 8, kLagSubfr = 40, kMaxPitchLen = 320;
constexpr int kAcbgN = 16, kAcbgM = 2;
constexpr float kGAcbRdMu = 0.014999999664723873f;
constexpr int kFcbgVN = 34, kFcbgVDeltaN = 67, kUvGainIdxLen = 90;
constexpr float kVGainMinDb = -100.0f, kVGainMaxDb = 0.0f, kVGainStepDb = 3.0f;
constexpr float kUvGainMinDb = -90.0f, kUvGainMaxDb = 0.0f, kUvGainStepDb = 1.0f;
constexpr float kRateAcbScale = 0.9f, kPitchSharpeningCoef = 0.9881f;
constexpr int kFcbSrvMax = 4, kGainSteps = 2;

constexpr int16_t kCbAcbgainsHrQ14[32] = {
    16039, 91,   0,    0,    4310,  4930, -1431, 2862, 2893,  0,   8009, 4075, 2754,  4223, 8367,  354,
    4640,  1254, -176, 2734, -1222, 5017, -476,  1506, 11351, 567, 1243, 0,    10601, 22,   14088, 108,
};
constexpr uint8_t kAcbgainsDcmfHr[272] = {
    254, 105, 212, 26,  110, 255, 202, 93,  152, 121, 110, 43,  150, 20,  81,  176, 255, 28,  100, 5,   26,  184, 61,
    29,  36,  26,  28,  9,   61,  4,   27,  116, 121, 255, 161, 39,  195, 215, 191, 75,  186, 178, 119, 82,  68,  41,
    43,  56,  188, 65,  243, 15,  74,  255, 205, 79,  123, 84,  95,  26,  139, 13,  67,  154, 81,  219, 173, 70,  219,
    165, 234, 102, 231, 255, 191, 119, 87,  60,  62,  59,  106, 255, 182, 49,  242, 196, 233, 95,  247, 228, 152, 96,
    81,  45,  54,  61,  236, 55,  178, 10,  56,  255, 131, 54,  85,  58,  59,  18,  93,  9,   43,  133, 123, 95,  224,
    24,  113, 202, 255, 105, 186, 134, 135, 38,  141, 18,  82,  111, 126, 97,  204, 34,  126, 186, 255, 141, 210, 147,
    149, 46,  165, 22,  113, 122, 96,  156, 185, 42,  188, 178, 255, 116, 248, 199, 157, 66,  109, 29,  69,  75,  102,
    207, 194, 57,  224, 193, 255, 107, 253, 242, 180, 95,  97,  44,  60,  64,  105, 119, 202, 39,  140, 189, 255, 110,
    207, 173, 165, 54,  119, 24,  75,  85,  74,  255, 142, 59,  214, 150, 182, 76,  194, 215, 138, 122, 61,  56,  41,
    45,  200, 53,  255, 17,  66,  238, 222, 109, 129, 78,  101, 21,  227, 11,  110, 243, 74,  255, 128, 50,  187, 149,
    154, 63,  165, 184, 115, 101, 52,  47,  37,  34,  159, 66,  232, 26,  86,  196, 255, 146, 171, 113, 134, 31,  245,
    16,  145, 190, 255, 29,  182, 7,   33,  235, 115, 55,  59,  37,  47,  11,  139, 6,   60,  234,
};
constexpr uint8_t kFcbgVDcmf[34] = {
    107, 12,  17,  25,  31,  41,  52,  65,  83, 103, 122, 146, 169, 191, 210, 227, 240,
    249, 255, 253, 246, 229, 200, 161, 120, 82, 51,  29,  14,  6,   2,   2,   2,   2,
};
constexpr uint8_t kFcbgVDeltaDcmf[67] = {
    1,  1,  1,  1,  1,  1,  1,  1,  2,   3,   4,   6,   8,   10, 12, 12, 12, 13, 14, 14, 14, 13, 12,
    11, 10, 9,  8,  9,  15, 33, 65, 119, 196, 255, 220, 144, 90, 57, 36, 23, 17, 14, 12, 12, 12, 13,
    12, 12, 12, 12, 12, 11, 11, 10, 9,   7,   6,   4,   3,   2,  1,  1,  1,  1,  1,  1,  1,
};

constexpr float kInterpolKernel[2 * kInterpolDelay] = {-6.3925986e-6f, 0.00011064114f, -0.0009153038f,  0.00484772f,
                                                       -0.018698348f,  0.05759091f,    -0.15997477f,    0.6170455f,
                                                       0.61704546f,    -0.15997475f,   0.057590906f,    -0.018698348f,
                                                       0.00484772f,    -0.0009153038f, 0.000110641144f, -6.392598e-6f};

float dot(const float* a, const float* b, int l) {
  float r = 0.0f;
  for (int i = 0; i < l; ++i) r += a[i] * b[i];
  return r;
}
float nrg(const float* x, int n) {
  float r = 0.0f;
  for (int i = 0; i < n; ++i) r += x[i] * x[i];
  return r;
}
void celpQ(const float* num, const float* den, int l, float* q) {
  for (int i = 0; i < l; ++i) q[i] = (num[i] * num[i]) / den[i];
}

// The symmetric Toeplitz multiply; x readable to n + lResp (zero padded), c[2 lResp - 1] = 0.
void multSymToepl2(const float* c, int lResp, const float* x, float* y, int n) {
  int len = lResp, nn = 0;
  for (; nn < lResp - 1; ++nn, ++len) y[nn] = dot(c + lResp - 1 - nn, x, len);
  len = 2 * lResp;
  for (; nn < n - lResp; ++nn) y[nn] = dot(c, x + nn + 1 - lResp, len);
  for (; nn < n; ++nn) {
    --len;
    y[nn] = dot(c, x + nn + 1 - lResp, len);
  }
}

// AR(16), the 16-sample state in y[yBase - 16, yBase).
void filtAr16(const float* x, int n, const float* coef, int yBase, float* y) {
  for (int nn = 0; nn < n; ++nn) {
    float res = x[nn];
    for (int i = 0; i < 16; ++i) res -= coef[16 - i] * y[yBase + nn - 16 + i];
    y[yBase + nn] = res;
  }
}

// MA with coefLen - 1 history samples before x[xBase]; taps applied in ascending order.
void filtMa(const float* x, int xBase, int n, const float* coef, int coefLen, float* y) {
  int i = 0;
  if (coef[0] == 1.0f) {
    for (int k = 0; k < n; ++k) y[k] = x[xBase + k] + coef[1] * x[xBase - 1 + k];
    i = 2;
  } else {
    for (int k = 0; k < n; ++k) y[k] = coef[0] * x[xBase + k];
    i = 1;
  }
  for (; i < coefLen; ++i)
    for (int k = 0; k < n; ++k) y[k] += coef[i] * x[xBase - i + k];
}

void filtMa9(const float* x, int xBase, int n, const float* coef, float* y) {
  for (int nn = 0; nn < n; ++nn) {
    float res = 0.0f;
    for (int i = 0; i < 10; ++i) res += coef[i] * x[xBase + nn - i];
    y[nn] = res;
  }
}

void dcmfToCmf(const uint8_t* dcmf, int len, uint16_t* cmf) {
  int32_t sum = 0;
  for (int n = 0; n < len; ++n) {
    const int32_t t = std::min((dcmf[n] + 1) * (dcmf[n] + 1), 65535);
    cmf[n + 1] = static_cast<uint16_t>(t);
    sum += t;
  }
  cmf[0] = 0;
  for (int n = 1; n <= len; ++n) cmf[n] = static_cast<uint16_t>(cmf[n - 1] + (cmf[n] * (32767 - len)) / sum + 1);
}
void cmfToBits(const uint16_t* cmf, int len, float* bits) {
  for (int i = 0; i < len - 1; ++i)
    bits[i] = -m::log2f(static_cast<float>(cmf[i + 1] - cmf[i]) / static_cast<float>(cmf[len - 1]));
}

int getMaxi(const float* x, int len) {
  int bi = 0;
  float best = x[0];
  for (int i = 1; i < len; ++i)
    if (x[i] > best) best = x[i], bi = i;
  return bi;
}

struct CelpTables {
  std::array<float, (kAcbgN + 1) * kAcbgN> acbgInvProbLr{}, acbgInvProbHr{};
  std::array<float, kFcbgVN> fcbgainsV{}, fcbgVInvProb{};
  std::array<float, kUvGainIdxLen + 1> fcbgainsUv{};
  std::array<float, kFcbgVDeltaN> fcbgVDeltaInvProb{};
  CelpTables() {
    // 2^(bits * mu): exp2f in the Rust build (LLVM's pow(2, x)).
    std::array<uint16_t, (kAcbgN + 1) * (kAcbgN + 1)> hr{};
    for (int i = 0; i <= kAcbgN; ++i) {
      dcmfToCmf(kAcbgainsDcmfHr + i * kAcbgN, kAcbgN, hr.data() + i * (kAcbgN + 1));
      cmfToBits(tables::cc().acbgainsLr + i * (kAcbgN + 1), kAcbgN + 1, acbgInvProbLr.data() + i * kAcbgN);
      cmfToBits(hr.data() + i * (kAcbgN + 1), kAcbgN + 1, acbgInvProbHr.data() + i * kAcbgN);
      for (int j = 0; j < kAcbgN; ++j) {
        float& lr = acbgInvProbLr[static_cast<size_t>(i * kAcbgN + j)];
        float& h = acbgInvProbHr[static_cast<size_t>(i * kAcbgN + j)];
        lr = m::exp2f(lr * kGAcbRdMu);
        h = m::exp2f(h * kGAcbRdMu);
      }
    }
    std::array<uint16_t, kFcbgVN + 1> vCmf{};
    std::array<uint16_t, kFcbgVDeltaN + 1> vDeltaCmf{};
    dcmfToCmf(kFcbgVDcmf, kFcbgVN, vCmf.data());
    dcmfToCmf(kFcbgVDeltaDcmf, kFcbgVDeltaN, vDeltaCmf.data());
    cmfToBits(vCmf.data(), kFcbgVN + 1, fcbgVInvProb.data());
    for (float& v : fcbgVInvProb) v = m::exp2f(v * kGAcbRdMu);
    cmfToBits(vDeltaCmf.data(), kFcbgVDeltaN + 1, fcbgVDeltaInvProb.data());
    for (float& v : fcbgVDeltaInvProb) v = m::exp2f(v * kGAcbRdMu);
    for (size_t ix = 0; ix < fcbgainsV.size(); ++ix)
      fcbgainsV[ix] = m::powf(10.0f, 0.05f * (static_cast<float>(ix) * kVGainStepDb + kVGainMinDb));
    for (size_t ix = 0; ix < fcbgainsUv.size(); ++ix)
      fcbgainsUv[ix] = m::powf(10.0f, 0.05f * (static_cast<float>(ix) * kUvGainStepDb + kUvGainMinDb));
  }
};
const CelpTables& celpTables() {
  static const CelpTables t;
  return t;
}

const int16_t* acbCb(bool lowRate) { return lowRate ? tables::cc().acbgainsCbLrQ14 : kCbAcbgainsHrQ14; }

void acbDequant(bool lowRate, int idx, float* g) {
  const float sc = 1.0f / static_cast<float>(1 << 14);
  for (int m = 0; m < kAcbgM; ++m) g[m] = static_cast<float>(acbCb(lowRate)[idx * kAcbgM + m]) * sc;
}

void acbSynthesize(int len, const float* basis, const float* g, float* acb) {
  for (int i = 0; i < len; ++i) acb[i] = basis[i] * g[0];
  for (int i = 0; i < len; ++i) acb[i] += g[1] * basis[len + i];
}

// The LTP basis per 40-sample block; extends the excitation history in place.
void synLtpBasis(const float* lags, int nLags, float* state, int stateLen, float* basis) {
  int p = stateLen - nLags * kLagSubfr;
  for (int sf = 0; sf < nLags; ++sf, p += kLagSubfr) {
    const int iLag = rustCastI32(std::floor(lags[sf]));
    const int b1 = (nLags + sf) * kLagSubfr;
    if (static_cast<float>(iLag) == lags[sf]) {
      for (int i = 0; i < kLagSubfr; ++i) state[p + i] = state[p + i - iLag];
      for (int i = 0; i < kLagSubfr; ++i) basis[sf * kLagSubfr + i] = state[p + i];
      for (int i = 0; i < kLagSubfr; ++i) basis[b1 + i] = state[p + i - iLag - 1] + state[p + i - iLag + 1];
      continue;
    }
    const float first = dot(state + (p - 1 - iLag - kInterpolDelay), kInterpolKernel, 2 * kInterpolDelay);
    const int src = p - iLag - kInterpolDelay;
    for (int nn = 0; nn < kLagSubfr; ++nn) {
      float r = 0.0f;
      for (int i = 0; i < 8; ++i) r += (state[src + nn + i] + state[src + nn + 15 - i]) * kInterpolKernel[i];
      state[p + nn] = r;
    }
    const float last = dot(state + (p + kLagSubfr - iLag - kInterpolDelay), kInterpolKernel, 2 * kInterpolDelay);
    for (int i = 0; i < kLagSubfr; ++i) basis[sf * kLagSubfr + i] = state[p + i];
    basis[b1] = first + state[p + 1];
    for (int i = 0; i < kLagSubfr - 2; ++i) basis[b1 + 1 + i] = state[p + i] + state[p + i + 2];
    basis[b1 + kLagSubfr - 1] = state[p + kLagSubfr - 2] + last;
  }
}

void calcDAbsSign(const float* d, int l, float* dAbs, float* dSign) {
  for (int i = 0; i < l; ++i) {
    if (d[i] > 0.0f) {
      dAbs[i] = d[i];
      dSign[i] = 1.0f;
    } else {
      dAbs[i] = -d[i];
      dSign[i] = -1.0f;
    }
  }
}

bool checkIfBetter(float wnrg, float& thr, float perPulse) {
  thr += perPulse;
  if (wnrg > thr) {
    thr = wnrg;
    return true;
  }
  return false;
}

int phiColOffset(int col) { return kMaxSf - col; }
void nonZeroRange(int col, int percRespLen, int len, int& lo, int& hi) {
  lo = std::max(col - percRespLen + 1, 0);
  hi = std::min(col + percRespLen, len);
}

int16_t pulseCode(float sign, int pos) {
  return sign > 0.0f ? static_cast<int16_t>(1 + pos) : static_cast<int16_t>(-(1 + pos));
}

float wnrg2(const float* c, const float* x) {
  return x[0] * (c[0] * x[0] + c[1] * x[1]) + x[1] * (c[2] * x[0] + c[3] * x[1]);
}
float wnrg3(const float* c, const float* x) {
  return x[0] * (c[0] * x[0] + c[1] * x[1] + c[2] * x[2]) + x[1] * (c[3] * x[0] + c[4] * x[1] + c[5] * x[2]) +
         x[2] * (c[6] * x[0] + c[7] * x[1] + c[8] * x[2]);
}

int16_t rustCastI16(float x) {
  if (x != x) return 0;
  return static_cast<int16_t>(std::clamp(rustCastI32(x), -32768, 32767));
}

int16_t quantGainUv(float g) {
  float db = 20.0f * m::log10f(g + 1.0e-16f);
  db = rustMin(rustMax(db, kUvGainMinDb), kUvGainMaxDb);
  return rustCastI16(std::round((db - kUvGainMinDb) / kUvGainStepDb));
}

void fcbSynthesize(int len, const int16_t* pulses, int n, float* fcb) {
  std::fill_n(fcb, len, 0.0f);
  for (int k = 0; k < n; ++k) {
    const int sign = 1 + 2 * (pulses[k] >> 15);
    fcb[pulses[k] * sign - 1] += static_cast<float>(sign);
  }
}

}  // namespace

void celpGetMaxiK(const float* x, int32_t* idx, int xLen, int k) noexcept {
  // Repeated selection: the first unselected value seeds each round (so a NaN can win), strict >
  // after; past the candidates index 0 repeats.
  std::array<bool, kMaxSf> taken{};
  for (int kk = 0; kk < k; ++kk) {
    float best = -std::numeric_limits<float>::max();
    int bi = 0;
    bool found = false;
    for (int n = 0; n < xLen; ++n)
      if (!taken[static_cast<size_t>(n)] && (!found || x[n] > best)) best = x[n], bi = n, found = true;
    taken[static_cast<size_t>(bi)] = true;
    idx[kk] = bi;
  }
}

void distributeFcbSurv(std::span<int16_t> numsurv, int maxPulses, int totSurv) noexcept {
  if (maxPulses <= 1) {
    numsurv[0] = 1;
    return;
  }
  for (int i = 0; i < maxPulses; ++i) numsurv[static_cast<size_t>(i)] = 1;
  int sum = maxPulses;
  const int extra = std::min((totSurv - maxPulses) / (maxPulses - 1), kFcbSrvMax - 1);
  for (int i = 0; i < maxPulses - 1; ++i)
    numsurv[static_cast<size_t>(i)] = static_cast<int16_t>(numsurv[static_cast<size_t>(i)] + extra);
  sum += extra * (maxPulses - 1);
  for (int ix = maxPulses - 2; sum < totSurv && ix >= 0; --ix)
    if (numsurv[static_cast<size_t>(ix)] < kFcbSrvMax) {
      ++numsurv[static_cast<size_t>(ix)];
      ++sum;
    }
}

CelpEncoder::CelpEncoder(bool lowRate, int percRespLen, int fcbSubfrLen, int subfrPerPacket) noexcept
    : acbStateLen_(fcbSubfrLen + kMaxPitchLen + kInterpolDelay),
      subfrPerPacket_(subfrPerPacket),
      fcbSubfrLen_(fcbSubfrLen),
      percRespLen_(percRespLen),
      lowRate_(lowRate),
      useMa9_(percRespLen == 10) {
  (void)celpTables();
  // Only dedups identical pulse sets in the beam; a fixed LCG as in the Rust port.
  uint64_t s = 0x9E3779B97F4A7C15ull;
  for (uint64_t& v : sgntrs_)
    v = s =
        utils::wrappingAdd(utils::wrappingMul(s, uint64_t{6364136223846793005ull}), uint64_t{1442695040888963407ull});
  const float scale = 1.0f / static_cast<float>(2 * kPercRespLenDefault + 1);
  for (int i = 0; i < percRespLen; ++i)
    hanningWin_[static_cast<size_t>(i)] = m::sinf(kPi * static_cast<float>(percRespLen + i + 1) * scale);
}

void CelpEncoder::percFiltMa(const float* x, int xBase, int n, const float* coef, int coefLen, float* y) const {
  if (useMa9_) filtMa9(x, xBase, n, coef, y);
  else filtMa(x, xBase, n, coef, coefLen, y);
}

void CelpEncoder::fcbSearch(const float* d, const std::array<float, 2>& wnrgPerPulse,
                            const std::array<int16_t, 2>& maxPulses, Out4 o) {
  const int len = fcbSubfrLen_;
  o.nPulses = {};
  std::array<float, kMaxSf> dAbs{}, dSign{}, num{}, den{}, q{};
  std::array<int, kMaxPulsesPerSf> pos{};
  calcDAbsSign(d, len, dAbs.data(), dSign.data());
  for (int i = 0; i < len; ++i) den[static_cast<size_t>(i)] = phi_[0] + 1e-16f;
  std::copy_n(dAbs.begin(), len, num.begin());
  pos[0] = getMaxi(num.data(), len);
  std::array<float, 2> thr{};
  {
    const auto p0 = static_cast<size_t>(pos[0]);
    const float ratio = num[p0] / den[p0], w = num[p0] * ratio;
    if (checkIfBetter(w, thr[kCelpRateMain], wnrgPerPulse[kCelpRateMain])) {
      o.nPulses[kCelpRateMain] = 1;
      o.wnrg = {w, w};
      o.gainFromSearch = {ratio, ratio};
      o.fcbWnrg = {den[p0], den[p0]};
      if (maxPulses[kCelpRateFec] > 0) o.nPulses[kCelpRateFec] = o.nPulses[kCelpRateMain];
    }
  }
  for (int pulseNr = 1; pulseNr < maxPulses[kCelpRateMain]; ++pulseNr) {
    const int position = pos[static_cast<size_t>(pulseNr - 1)];
    const float sgn = dSign[static_cast<size_t>(position)];
    for (int i = 0; i < len; ++i) num[static_cast<size_t>(i)] += dAbs[static_cast<size_t>(position)];
    int nz0 = 0, nz1 = 0;
    nonZeroRange(position, percRespLen_, len, nz0, nz1);
    const int colOff = phiColOffset(position);
    float dDen = 0.0f;
    for (int i = 0; i < pulseNr - 1; ++i) {
      const int pi = pos[static_cast<size_t>(i)];
      dDen += phiFlip_[static_cast<size_t>(colOff + pi)] * dSign[static_cast<size_t>(pi)];
    }
    dDen *= 2.0f * sgn;
    dDen += phiFlip_[static_cast<size_t>(colOff + position)];
    for (int i = 0; i < len; ++i) den[static_cast<size_t>(i)] += dDen;
    for (int i = nz0; i < nz1; ++i)
      den[static_cast<size_t>(i)] +=
          2.0f * sgn * dSign[static_cast<size_t>(i)] * phiFlip_[static_cast<size_t>(colOff + i)];
    celpQ(num.data(), den.data(), len, q.data());
    pos[static_cast<size_t>(pulseNr)] = getMaxi(q.data(), len);
    const auto pp = static_cast<size_t>(pos[static_cast<size_t>(pulseNr)]);
    if (checkIfBetter(q[pp], thr[kCelpRateMain], wnrgPerPulse[kCelpRateMain])) {
      o.nPulses[kCelpRateMain] = static_cast<int16_t>(pulseNr + 1);
      o.wnrg[kCelpRateMain] = q[pp];
      o.gainFromSearch[kCelpRateMain] = num[pp] / den[pp];
      o.fcbWnrg[kCelpRateMain] = den[pp];
    }
    if (maxPulses[kCelpRateFec] >= pulseNr && checkIfBetter(q[pp], thr[kCelpRateFec], wnrgPerPulse[kCelpRateFec])) {
      o.nPulses[kCelpRateFec] = static_cast<int16_t>(pulseNr + 1);
      o.wnrg[kCelpRateFec] = q[pp];
      o.gainFromSearch[kCelpRateFec] = num[pp] / den[pp];
      o.fcbWnrg[kCelpRateFec] = den[pp];
    }
  }
  for (size_t r = 0; r < 2; ++r) {
    if (thr[r] > 0.0f) {
      for (int i = 0; i < o.nPulses[r]; ++i) {
        const int p = pos[static_cast<size_t>(i)];
        o.pulses[r][static_cast<size_t>(i)] = pulseCode(dSign[static_cast<size_t>(p)], p);
      }
    } else {
      o.wnrg[r] = o.gainFromSearch[r] = o.fcbWnrg[r] = 0.0f;
      o.nPulses[r] = 0;
    }
  }
}

void CelpEncoder::addPulse(int fcbIdx, const float* dAbs, const float* dSign, int numsurv, int idx, int lag,
                           float pitchSharp) {
  Beam& sc = beam_;
  const int n = fcbSubfrLen_;
  const Fcb f = sc.fcbs[static_cast<size_t>(fcbIdx)];
  const FcbState& rd = sc.read()[f.stateIdx];
  FcbState& wr = sc.write()[idx];
  const auto np = static_cast<size_t>(f.nPulses);
  const float add = dAbs[f.posNew];
  for (int i = 0; i < n; ++i) wr.num[static_cast<size_t>(i)] = rd.num[static_cast<size_t>(i)] + add;
  std::copy_n(rd.den.begin(), n, wr.den.begin());
  const auto phi = [&](int i) { return phiFlip_[static_cast<size_t>(i)]; };
  if (pitchSharp == 0.0f) {
    int nz0 = 0, nz1 = 0;
    nonZeroRange(f.posNew, percRespLen_, n, nz0, nz1);
    const int colOff = phiColOffset(f.posNew);
    float dDen = 0.0f;
    for (size_t k = 0; k < np; ++k) dDen += phi(colOff + rd.pulsePositions[k]) * rd.pulseSigns[k];
    dDen *= 2.0f * f.signNew;
    dDen += phi(colOff + f.posNew);
    for (int i = 0; i < n; ++i) wr.den[static_cast<size_t>(i)] += dDen;
    for (int i = nz0; i < nz1; ++i) wr.den[static_cast<size_t>(i)] += 2.0f * f.signNew * dSign[i] * phi(colOff + i);
  } else {
    // Cross terms of the new pulse train against each earlier one, then against itself.
    float dDen = 0.0f, g1 = 1.0f;
    for (int p = f.posNew; p < n; p += lag, g1 *= pitchSharp) {
      const int colOff = phiColOffset(p);
      for (size_t k = 0; k < np; ++k) {
        float g2 = g1;
        for (int q = rd.pulsePositions[k]; q < n; q += lag) {
          dDen += g2 * phi(colOff + q) * rd.pulseSigns[k];
          g2 *= pitchSharp;
        }
      }
    }
    dDen *= 2.0f * f.signNew;
    g1 = 1.0f;
    for (int p1 = f.posNew; p1 < n; p1 += lag, g1 *= pitchSharp) {
      const int colOff = phiColOffset(p1);
      float g2 = g1;
      for (int p2 = f.posNew; p2 < n; p2 += lag) {
        dDen += g2 * phi(colOff + p2);
        g2 *= pitchSharp;
      }
    }
    for (int i = 0; i < n; ++i) wr.den[static_cast<size_t>(i)] += dDen;
    std::fill_n(sc.ddDen.begin(), n, 0.0f);
    g1 = 1.0f;
    for (int p = f.posNew; p < n; p += lag, g1 *= pitchSharp) {
      int nz0 = 0, nz1 = 0;
      nonZeroRange(p, percRespLen_, n, nz0, nz1);
      const int colOff = phiColOffset(p);
      float g2 = g1;
      for (int k = 0; k < n; k += lag) {
        const int s = std::max(nz0 - k, 0), e = std::min(n - k, nz1 - k);
        for (int i = s; i < e; ++i) sc.ddDen[static_cast<size_t>(i)] += g2 * phi(colOff + i + k);
        g2 *= pitchSharp;
      }
    }
    for (int i = 0; i < n; ++i)
      wr.den[static_cast<size_t>(i)] += 2.0f * f.signNew * dSign[i] * sc.ddDen[static_cast<size_t>(i)];
  }
  std::copy_n(rd.pulsePositions.begin(), np, wr.pulsePositions.begin());
  std::copy_n(rd.pulseSigns.begin(), np, wr.pulseSigns.begin());
  wr.pulsePositions[np] = f.posNew;
  wr.pulseSigns[np] = f.signNew;

  celpQ(wr.num.data(), wr.den.data(), n, sc.q.data());
  std::array<int32_t, kCelpMaxNumSurv> sortIx{};
  celpGetMaxiK(sc.q.data(), sortIx.data(), n, numsurv);
  for (int i = 0; i < numsurv; ++i) {
    const int p = sortIx[static_cast<size_t>(i)];
    const uint64_t sgntr = utils::wrappingAdd(f.sgntr, sgntrs_[static_cast<size_t>(p)]);
    bool unique = true;
    for (int u = 0; u < sc.uniqueSize; ++u)
      if (sc.unique[static_cast<size_t>(u)] == sgntr) unique = false;
    if (!unique) continue;
    sc.cands[static_cast<size_t>(sc.candsSize++)] = {
        sc.q[static_cast<size_t>(p)], f.nPulses + 1, p, dSign[p], sgntr, idx};
    sc.unique[static_cast<size_t>(sc.uniqueSize++)] = sgntr;
  }
}

void CelpEncoder::fcbSearchDeldec(const float* d, float pitchSharp, int lag, const std::array<float, 2>& wnrgPerPulse,
                                  const std::array<int16_t, 2>& maxPulses, std::span<const int16_t> surv, Out4 o) {
  Beam& sc = beam_;
  const int n = fcbSubfrLen_;
  sc.fcbsSize = sc.candsSize = sc.uniqueSize = 0;
  std::array<float, kMaxSf> dAbs{}, dSign{};
  const float phi0 = phi_[0];
  if (pitchSharp != 0.0f && lag > 0 && lag < n) {
    std::copy_n(d, n, sc.dNew.begin());
    for (int j = 0; j < n; ++j) {
      float g = pitchSharp;
      for (int i = lag + j; i < n; i += lag) {
        sc.dNew[static_cast<size_t>(j)] += g * d[i];
        g *= pitchSharp;
      }
    }
    calcDAbsSign(sc.dNew.data(), n, dAbs.data(), dSign.data());
  } else {
    calcDAbsSign(d, n, dAbs.data(), dSign.data());
    pitchSharp = 0.0f;
  }
  std::array<Fcb, 2> bestFcb{};
  std::array<FcbState, 2> bestState{};
  std::array<float, 2> thr{};
  {
    FcbState& st = sc.write()[0];
    std::copy_n(dAbs.begin(), n, st.num.begin());
    if (pitchSharp == 0.0f) {
      std::fill_n(st.den.begin(), n, phi0 + 1e-16f);
    } else {
      int offset = n - 1;
      for (int i = n - 1; i >= 0; i -= lag) {
        float res = 1e-16f, g1 = 1.0f;
        for (int j = i; j < n; j += lag, g1 *= pitchSharp) {
          const int colOff = phiColOffset(j);
          float g2 = 1.0f;
          for (int k = i; k < n; k += lag) {
            res += g1 * g2 * phiFlip_[static_cast<size_t>(colOff + k)];
            g2 *= pitchSharp;
          }
        }
        const int len = std::min(lag, offset + 1);
        for (int jj = 0; jj < len; ++jj) st.den[static_cast<size_t>(offset - jj)] = res;
        offset -= len;
      }
    }
  }
  sc.swap();
  {
    const FcbState& st = sc.read()[0];
    if (pitchSharp == 0.0f) std::copy_n(st.num.begin(), n, sc.q.begin());
    else celpQ(st.num.data(), st.den.data(), n, sc.q.data());
  }
  const auto checkBest = [&](const Fcb& f, int r) {
    thr[static_cast<size_t>(r)] += wnrgPerPulse[static_cast<size_t>(r)];
    if (f.wnrg > thr[static_cast<size_t>(r)]) {
      thr[static_cast<size_t>(r)] = f.wnrg;
      bestFcb[static_cast<size_t>(r)] = f;
      bestState[static_cast<size_t>(r)] = sc.read()[f.stateIdx];
    }
  };
  std::array<int32_t, kCelpMaxNumSurv> sortIx{};
  celpGetMaxiK(sc.q.data(), sortIx.data(), n, surv[0]);
  for (int i = 0; i < surv[0]; ++i) {
    const auto p = static_cast<size_t>(sortIx[static_cast<size_t>(i)]);
    sc.fcbs[static_cast<size_t>(sc.fcbsSize++)] = {
        (sc.read()[0].num[p] * sc.read()[0].num[p]) / sc.read()[0].den[p], 0, static_cast<int>(p), dSign[p], sgntrs_[p], 0};
  }
  checkBest(sc.fcbs[0], kCelpRateMain);
  if (maxPulses[kCelpRateFec] > 0) checkBest(sc.fcbs[0], kCelpRateFec);

  if (maxPulses[kCelpRateMain] > 1) {
    for (int pulseNr = 2; pulseNr < maxPulses[kCelpRateMain]; ++pulseNr) {
      sc.candsSize = sc.uniqueSize = 0;
      const int numsurv = surv[static_cast<size_t>(pulseNr - 1)];
      for (int i = 0; i < sc.fcbsSize; ++i) addPulse(i, dAbs.data(), dSign.data(), numsurv, i, lag, pitchSharp);
      sc.swap();
      for (int i = 0; i < sc.candsSize; ++i) sc.q[static_cast<size_t>(i)] = sc.cands[static_cast<size_t>(i)].wnrg;
      celpGetMaxiK(sc.q.data(), sortIx.data(), sc.candsSize, numsurv);
      sc.fcbsSize = 0;
      for (int i = 0; i < numsurv; ++i)
        sc.fcbs[static_cast<size_t>(sc.fcbsSize++)] = sc.cands[static_cast<size_t>(sortIx[static_cast<size_t>(i)])];
      checkBest(sc.fcbs[0], kCelpRateMain);
      if (maxPulses[kCelpRateFec] >= pulseNr) checkBest(sc.fcbs[0], kCelpRateFec);
    }
    // The last pulse: one survivor, main rate only.
    sc.candsSize = sc.uniqueSize = 0;
    for (int i = 0; i < sc.fcbsSize; ++i) addPulse(i, dAbs.data(), dSign.data(), 1, i, lag, pitchSharp);
    sc.swap();
    int best = 0;
    float mx = sc.cands[0].wnrg;
    for (int i = 1; i < sc.candsSize; ++i)
      if (sc.cands[static_cast<size_t>(i)].wnrg > mx) mx = sc.cands[static_cast<size_t>(i)].wnrg, best = i;
    checkBest(sc.cands[static_cast<size_t>(best)], kCelpRateMain);
  }

  for (size_t r = 0; r < 2; ++r) {
    const Fcb& b = bestFcb[r];
    for (int i = 0; i < b.nPulses; ++i)
      o.pulses[r][static_cast<size_t>(i)] = pulseCode(bestState[r].pulseSigns[static_cast<size_t>(i)],
                                                      bestState[r].pulsePositions[static_cast<size_t>(i)]);
    o.pulses[r][static_cast<size_t>(b.nPulses)] = pulseCode(b.signNew, b.posNew);
    if (b.wnrg > 0.0f) {
      o.wnrg[r] = b.wnrg;
      const auto pn = static_cast<size_t>(b.posNew);
      o.gainFromSearch[r] = bestState[r].num[pn] / bestState[r].den[pn];
      o.fcbWnrg[r] = bestState[r].den[pn];
      o.nPulses[r] = static_cast<int16_t>(b.nPulses + 1);
    } else {
      o.wnrg[r] = o.gainFromSearch[r] = o.fcbWnrg[r] = 0.0f;
      o.nPulses[r] = 0;
    }
  }
}

int CelpEncoder::calcAcbGain(int lResp, const float* acbBasis, const float* dLpc, Acbg& acbg, float* dLtp) const {
  const CelpTables& tbl = celpTables();
  const int n = fcbSubfrLen_;
  for (int m = 0; m < kAcbgM; ++m) {
    multSymToepl2(phiFlip_.data() + (kMaxSf - lResp + 1), lResp, acbBasis + m * n, acbg.acbBasisPhi.data() + m * n, n);
    for (int i = 0; i < kAcbgM; ++i)
      acbg.phiAcb[static_cast<size_t>(m * kAcbgM + i)] = dot(acbBasis + i * n, acbg.acbBasisPhi.data() + m * n, n);
    acbg.dAcbLpc[static_cast<size_t>(m)] = dot(acbBasis + m * n, dLpc, n);
  }
  float bestRd = 1e30f;
  int best = 0;
  const int transition = prevAcbIdx_[kCelpRateMain] == -1 ? 0 : prevAcbIdx_[kCelpRateMain] + 1;
  const float* invProb = (lowRate_ ? tbl.acbgInvProbLr.data() : tbl.acbgInvProbHr.data()) + transition * kAcbgN;
  const int16_t* cb = acbCb(lowRate_);
  const float sc = 1.0f / static_cast<float>(1 << 14);
  for (int k = 0; k < kAcbgN; ++k) {
    const float g[2] = {static_cast<float>(cb[k * kAcbgM]) * sc, static_cast<float>(cb[k * kAcbgM + 1]) * sc};
    const float werr =
        acbg.werrIn + wnrg2(acbg.phiAcb.data(), g) - 2.0f * (acbg.dAcbLpc[0] * g[0] + acbg.dAcbLpc[1] * g[1]);
    const float rd = werr * invProb[k];
    if (rd < bestRd) bestRd = rd, best = k;
  }
  // The FCB target.
  const float g0 = -static_cast<float>(cb[best * kAcbgM]) * sc;
  for (int i = 0; i < n; ++i) dLtp[i] = dLpc[i] + g0 * acbg.acbBasisPhi[static_cast<size_t>(i)];
  const float g1 = -static_cast<float>(cb[best * kAcbgM + 1]) * sc;
  for (int i = 0; i < n; ++i) dLtp[i] += g1 * acbg.acbBasisPhi[static_cast<size_t>(n + i)];
  return best;
}

float CelpEncoder::calcGainsV(float fcbWnrg, float gainFromSearch, const float* excFcb, const float* dLpc,
                              const Acbg& acbg, int r, std::array<int16_t, 2>& acbIdx,
                              std::array<int16_t, 2>& fcbIdx) const {
  const CelpTables& tbl = celpTables();
  const int n = fcbSubfrLen_;
  const auto ri = static_cast<size_t>(r);
  const float fcbgain = rustMax(gainFromSearch, 0.0f);
  float gainDb = 20.0f * m::log10f(fcbgain + 1.0e-16f);
  gainDb = rustMin(rustMax(gainDb, kVGainMinDb), kVGainMaxDb);
  const int maxGainIdx = rustCastI32(std::round((kVGainMaxDb - kVGainMinDb) / kVGainStepDb));
  float acbFcb[kAcbgM];
  for (int i = 0; i < kAcbgM; ++i) acbFcb[i] = dot(acbg.acbBasisPhi.data() + i * n, excFcb, n);
  constexpr int stride = kAcbgM + 1;
  float phiAll[stride * stride] = {};
  for (int i = 0; i < kAcbgM; ++i)
    for (int j = 0; j < kAcbgM; ++j) phiAll[i * stride + j] = acbg.phiAcb[static_cast<size_t>(i * kAcbgM + j)];
  for (int i = 0; i < kAcbgM; ++i) phiAll[i * stride + kAcbgM] = phiAll[kAcbgM * stride + i] = acbFcb[i];
  phiAll[kAcbgM * stride + kAcbgM] = fcbWnrg;
  const float dall[3] = {acbg.dAcbLpc[0], acbg.dAcbLpc[1], dot(dLpc, excFcb, n)};

  int gainIdxs[kGainSteps];
  float fcbgains[kGainSteps], fcbgInvProb[kGainSteps];
  int first = std::max(rustCastI32(std::floor((gainDb - kVGainMinDb) / kVGainStepDb)) - (kGainSteps - 1) / 2, 0);
  first = std::min(first, maxGainIdx - 1);
  const int offset = rustCastI32(std::floor((kVGainMinDb - kVGainMaxDb) / kVGainStepDb));
  for (int i = 0; i < kGainSteps; ++i) {
    gainIdxs[i] = first + i;
    fcbgains[i] = tbl.fcbgainsV[static_cast<size_t>(gainIdxs[i])];
    fcbgInvProb[i] = prevFcbIdx_[ri] == -1
                         ? tbl.fcbgVInvProb[static_cast<size_t>(gainIdxs[i])]
                         : tbl.fcbgVDeltaInvProb[static_cast<size_t>(prevFcbIdx_[ri] - gainIdxs[i] - offset)];
  }
  float bestRd = 1e30f;
  int bestAcb = 0, bestFcbg = 0;
  const int transition = prevAcbIdx_[ri] == -1 ? 0 : prevAcbIdx_[ri] + 1;
  const int16_t* cb = acbCb(lowRate_);
  const float* invProb = (lowRate_ ? tbl.acbgInvProbLr.data() : tbl.acbgInvProbHr.data()) + transition * kAcbgN;
  const float sc = 1.0f / static_cast<float>(1 << 14);
  for (int k = 0; k < kAcbgN; ++k) {
    float g[3] = {static_cast<float>(cb[k * kAcbgM]) * sc, static_cast<float>(cb[k * kAcbgM + 1]) * sc, 0.0f};
    for (int i = 0; i < kGainSteps; ++i) {
      g[2] = fcbgains[i];
      const float werr = acbg.werrIn + wnrg3(phiAll, g) - 2.0f * (dall[0] * g[0] + dall[1] * g[1] + dall[2] * g[2]);
      const float rd = werr * fcbgInvProb[i] * invProb[k];
      if (rd < bestRd) bestRd = rd, bestAcb = k, bestFcbg = gainIdxs[i];
    }
  }
  acbIdx[ri] = static_cast<int16_t>(bestAcb);
  fcbIdx[ri] = static_cast<int16_t>(std::min(std::max(bestFcbg, 0), maxGainIdx));
  return tbl.fcbgainsV[static_cast<size_t>(fcbIdx[ri])];
}

CelpSubframeOut CelpEncoder::encodeSubframe(std::span<const float> resLpc, const std::array<float, 17>& predcoef,
                                            std::span<const float> percWghtResp, std::span<const float> lags,
                                            std::array<float, 2> subfrImportance, std::array<int16_t, 2> fcbPulsesMax,
                                            std::span<const int16_t> surv) noexcept {
  const int lResp = percRespLen_, n = fcbSubfrLen_;
  const bool voiced = lags[1] > 0.0f;
  const float* res = resLpc.data();

  // The impulse response: AR(16) of the perceptual response, Hann-windowed.
  filtAr16(percWghtResp.data(), lResp, predcoef.data(), kOrder, impLpcBuf_.data());
  float* imp = impLpcBuf_.data() + kOrder;
  for (int i = 0; i < lResp; ++i) imp[i] *= hanningWin_[static_cast<size_t>(i)];

  std::array<float, 2 * kMaxLResp - 1> impRev{};
  constexpr int revBase = kMaxLResp - 1;
  for (int i = 0; i < lResp; ++i) impRev[static_cast<size_t>(revBase + i)] = imp[lResp - i - 1];
  {
    std::array<float, kMaxSf> phi{};
    percFiltMa(impRev.data(), revBase, lResp, imp, lResp, phi.data());
    std::reverse(phi.begin(), phi.begin() + lResp);
    std::fill(phi.begin() + lResp, phi.begin() + std::max(n, lResp), 0.0f);
    phi_ = phi;
  }
  phiFlip_.fill(0.0f);
  phiFlip_[kMaxSf] = phi_[0];
  for (int i = 0; i <= lResp; ++i) {
    phiFlip_[static_cast<size_t>(kMaxSf - i)] = phi_[static_cast<size_t>(i)];
    phiFlip_[static_cast<size_t>(kMaxSf + i)] = phi_[static_cast<size_t>(i)];
  }

  std::array<float, kMaxSf + kMaxLResp + 1> resPad{};
  std::copy_n(res, n, resPad.begin());
  std::array<float, kMaxSf> dLpc{};
  multSymToepl2(phiFlip_.data() + (kMaxSf - lResp + 1), lResp, resPad.data(), dLpc.data(), n);

  Acbg acbg;
  std::array<float, kMaxSf> zirLpc{};
  if (!ignoreZir_) {
    std::array<float, kMaxSf + kMaxLResp - 1> zirTmp{};
    constexpr int zt = kMaxLResp - 1;
    std::array<float, 2 * kMaxLResp - 1> htZir{};
    constexpr int ht = kMaxLResp - 1;
    const int stateLen = std::max(kOrder, lResp - 1);
    for (int i = 0; i < stateLen; ++i)
      zirTmp[static_cast<size_t>(zt - stateLen + i)] = stateWght_[static_cast<size_t>(kOrder + (n - stateLen) + i)];
    // In place: x[nn] (the zeroed region) is read before y[nn] is written.
    for (int nn = 0; nn < lResp; ++nn) {
      float r = zirTmp[static_cast<size_t>(zt + nn)];
      for (int i = 0; i < 16; ++i)
        r -= predcoef[static_cast<size_t>(16 - i)] * zirTmp[static_cast<size_t>(zt + nn - 16 + i)];
      zirTmp[static_cast<size_t>(zt + nn)] = r;
    }
    percFiltMa(zirTmp.data(), zt, lResp, percWghtResp.data(), lResp, zirLpc.data());
    for (int i = 0; i < lResp; ++i) zirTmp[static_cast<size_t>(zt + i)] = zirLpc[static_cast<size_t>(lResp - i - 1)];
    for (int i = 0; i < lResp - 1; ++i) zirTmp[static_cast<size_t>(zt - (lResp - 1) + i)] = 0.0f;
    percFiltMa(zirTmp.data(), zt, lResp, imp, lResp, htZir.data() + ht);
    std::reverse(htZir.begin() + ht, htZir.begin() + ht + lResp);
    acbg.werrIn = voiced
                      ? dot(dLpc.data(), res, n) + 2.0f * dot(htZir.data() + ht, res, lResp) + nrg(zirLpc.data(), lResp)
                      : 0.0f;
    for (int i = 0; i < lResp; ++i) dLpc[static_cast<size_t>(i)] += htZir[static_cast<size_t>(ht + i)];
  } else {
    acbg.werrIn = voiced ? dot(dLpc.data(), res, n) : 0.0f;
  }

  std::array<float, kMaxSf * kAcbgM> acbBasis{};
  std::array<float, kMaxSf> acb{}, dLtp{};
  std::array<int16_t, 2> acbIdx{-1, -1};
  if (voiced) {
    synLtpBasis(lags.data(), n / kLagSubfr, acbState_.data(), acbStateLen_, acbBasis.data());
    acbIdx[kCelpRateMain] = static_cast<int16_t>(calcAcbGain(lResp, acbBasis.data(), dLpc.data(), acbg, dLtp.data()));
    float g[2];
    acbDequant(lowRate_, acbIdx[kCelpRateMain], g);
    acbSynthesize(n, acbBasis.data(), g, acb.data());
    acbIdx[kCelpRateFec] = acbIdx[kCelpRateMain];
  }

  // The weighted target and the per-pulse thresholds.
  std::array<float, kMaxSf + 2 * kMaxLResp - 1> wtgtTmp{};
  constexpr int wt = kMaxLResp - 1;
  std::array<float, kMaxSf + kMaxLResp> wtgt{};
  std::copy_n(res, n, wtgtTmp.begin() + wt);
  if (voiced)
    for (int i = 0; i < n; ++i) wtgtTmp[static_cast<size_t>(wt + i)] += -kRateAcbScale * acb[static_cast<size_t>(i)];
  percFiltMa(wtgtTmp.data(), wt, n + lResp, imp, lResp, wtgt.data());
  for (int i = 0; i < lResp; ++i) wtgt[static_cast<size_t>(i)] += zirLpc[static_cast<size_t>(i)];
  const float nrgWtgt = nrg(wtgt.data(), n + lResp);
  std::array<float, 2> wnrgPerPulse{};
  for (size_t r = 0; r < 2; ++r) wnrgPerPulse[r] = nrgWtgt / (subfrImportance[r] + 1.0e-3f);
  const int iLag = rustCastI32(lags[static_cast<size_t>(n / kLagSubfr - 1)]);

  CelpSubframeOut out;
  std::array<float, 2> gainFromSearch{}, fcbWnrg{}, wnrg{};
  Out4 o{out.pulses, out.nPulses, wnrg, gainFromSearch, fcbWnrg};
  if (fcbPulsesMax[kCelpRateMain] > 0) {
    const float* target = voiced ? dLtp.data() : dLpc.data();
    const bool greedy = fcbPulsesMax[kCelpRateMain] - 1 > 0 &&
                        surv[static_cast<size_t>(fcbPulsesMax[kCelpRateMain] - 2)] == 1 && !lowRate_;
    if (greedy) fcbSearch(target, wnrgPerPulse, fcbPulsesMax, o);
    else
      fcbSearchDeldec(target, kPitchSharpeningCoef * (lowRate_ ? 1.0f : 0.0f), iLag, wnrgPerPulse, fcbPulsesMax, surv,
                      o);
  }

  // Gains per rate; fcbgain ends on the main rate's.
  std::array<int16_t, 2> gainIdx{-1, -1};
  float fcbgain = 0.0f;
  std::array<float, kMaxSf> excFcb{}, excFcbRaw{};
  const CelpTables& tbl = celpTables();
  for (size_t r = 0; r < 2; ++r) {
    fcbSynthesize(n, out.pulses[r].data(), out.nPulses[r], excFcbRaw.data());
    std::copy_n(excFcbRaw.begin(), n, excFcb.begin());
    if (out.nPulses[r] <= 0) continue;
    if (voiced) {
      if (lowRate_ && iLag >= 0)  // Rust's `as usize` of a negative lag empties the loop
        for (int i = iLag; i < n; ++i)
          excFcb[static_cast<size_t>(i)] += excFcb[static_cast<size_t>(i - iLag)] * kPitchSharpeningCoef;
      fcbgain = calcGainsV(fcbWnrg[r], gainFromSearch[r], excFcb.data(), dLpc.data(), acbg, static_cast<int>(r), acbIdx,
                           gainIdx);
    } else {
      gainIdx[r] = quantGainUv(gainFromSearch[r]);
      fcbgain = tbl.fcbgainsUv[static_cast<size_t>(std::clamp<int>(gainIdx[r], 0, kUvGainIdxLen))];
    }
    for (int i = 0; i < n; ++i) excFcb[static_cast<size_t>(i)] *= fcbgain;
  }

  // The excitation fed back: exc_fcb (main) plus, voiced, the ACB.
  std::copy_n(excFcb.begin(), n, out.excLpc.begin());
  if (voiced) {
    float g[2];
    acbDequant(lowRate_, acbIdx[kCelpRateMain], g);
    acbSynthesize(n, acbBasis.data(), g, acb.data());
    for (int i = 0; i < n; ++i) out.excLpc[static_cast<size_t>(i)] += acb[static_cast<size_t>(i)];
  }
  // Shift the ACB history down one subframe and write the excitation before the trailing slot.
  std::copy(acbState_.begin() + n, acbState_.begin() + (acbStateLen_ - n), acbState_.begin());
  std::copy_n(out.excLpc.begin(), n, acbState_.begin() + (acbStateLen_ - 2 * n));

  if (!ignoreZir_) {
    std::array<float, kMaxSf> err{};
    for (int i = 0; i < n; ++i) err[static_cast<size_t>(i)] = res[i] - out.excLpc[static_cast<size_t>(i)];
    std::copy(stateErrLpcSyn_.begin(), stateErrLpcSyn_.end(), stateWght_.begin());
    filtAr16(err.data(), n, predcoef.data(), kOrder, stateWght_.data());
    std::copy_n(stateWght_.begin() + kOrder + (n - kOrder), kOrder, stateErrLpcSyn_.begin());
  }

  if (++subfrCnt_ == subfrPerPacket_) {
    prevAcbIdx_ = prevFcbIdx_ = {-1, -1};
    subfrCnt_ = 0;
  } else {
    for (size_t r = 0; r < 2; ++r) {
      prevAcbIdx_[r] = voiced ? acbIdx[r] : -1;
      prevFcbIdx_[r] = voiced ? gainIdx[r] : -1;
    }
  }
  fcbgain_ = fcbgain;
  out.acbIdx = acbIdx;
  out.gainIdx = gainIdx;
  return out;
}

}  // namespace wa::voip::mlow
