// Port of whatsapp-rust wacore/src/voip/mlow/smpl_lpc.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
#include "voip/mlow/analysis_lpc.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstdlib>

#include "utils/wrapping.h"
#include "voip/mlow/analysis_perc.h"
#include "voip/mlow/common.h"
#include "voip/mlow/math.h"

namespace wa::voip::mlow {
namespace {

constexpr float kPi = 3.1415926535897f;
constexpr double kPiF64 = static_cast<double>(kPi);
constexpr float kLpcReg = 5e-7f, kLpcBwe = 0.9985f;  // J#10736: 0x3f7f9db2
constexpr int kWin120msLen = 264, kWin3LongLen = 64, kWin3ShortLen = 32;
constexpr int kNfft4 = kLpcNfft / 4;

struct LpcWindows {
  std::array<float, kWin120msLen> leading{};
  std::array<float, kWin3LongLen> trailingLong{};
  std::array<float, kWin3ShortLen> trailingShort{};
  LpcWindows() {
    const auto ang = [](size_t i, size_t n) {
      return (static_cast<float>(i) + 1.0f) / (static_cast<float>(n) + 1.0f) * kPi / 2.0f;
    };
    for (size_t i = 0; i < leading.size(); ++i) leading[i] = m::sinf(ang(i, leading.size()));
    for (size_t i = 0; i < trailingLong.size(); ++i) trailingLong[i] = m::cosf(ang(i, trailingLong.size()));
    for (size_t i = 0; i < trailingShort.size(); ++i) trailingShort[i] = m::cosf(ang(i, trailingShort.size()));
  }
};
const LpcWindows& lpcWindows() {
  static const LpcWindows w;
  return w;
}

// cos at the two table points where m::cos rounds the other way from glibc (both its FMA and
// non-FMA builds), so the table equals the reference's; MlowLpc.DctTablesMatchGlibc pins the rest.
double dctCos(double x) {
  if (std::bit_cast<uint64_t>(x) == std::bit_cast<uint64_t>(0x1.4527a42ap+2)) return 0x1.70885be9c35c8p-2;
  if (std::bit_cast<uint64_t>(x) == std::bit_cast<uint64_t>(0x1.6c6cbcfp+1)) return -0x1.e9f41631f0c6p-1;
  return m::cos(x);
}

using Row = std::array<double, kNfft4>;

// row[k] = cos(omega) * scale, omega accumulated with a running fmod (not k * domega).
Row cosRow(double domega, double scale) {
  Row row{};
  double omega = 0.0;
  const double twoPi = 2.0 * kPiF64;
  for (double& v : row) {
    v = dctCos(omega) * scale;
    double r = std::fmod(omega + domega, twoPi);  // f64::rem_euclid
    if (r < 0.0) r += std::fabs(twoPi);
    omega = r;
  }
  return row;
}

struct DctTables {
  std::array<Row, kLpcOrder / 2> cdif{};
  std::array<Row, kLpcOrder / 4> csumdiff{}, csumsum{};
  DctTables() {
    const double twoPi = 2.0 * kPiF64;
    for (size_t j = 0; j < cdif.size(); ++j)
      cdif[j] = cosRow(static_cast<double>(1 + j * 2) * twoPi / kLpcNfft, 2.0 / kLpcNfft);
    for (size_t j = 0; j < csumdiff.size(); ++j)
      csumdiff[j] = cosRow(static_cast<double>(2 + j * 4) * twoPi / kLpcNfft, 1.0 / kLpcNfft);
    for (size_t j = 0; j < csumsum.size(); ++j)
      csumsum[j] = cosRow(static_cast<double>(4 + j * 4) * twoPi / kLpcNfft, 1.0 / kLpcNfft);
  }
};
const DctTables& dctTables() {
  static const DctTables t;
  return t;
}

// The autocorrelation R[0..16] from F2[0..256] via the cosine sums, in double.
void bruteDct(const double* f2, double* r) {
  const DctTables& t = dctTables();
  constexpr int half = kLpcNfft / 2;
  double f2sum = 0.0;
  Row dif{}, sumsum{}, sumdif{};
  for (int n = 0; n < kNfft4; ++n) {
    const auto i = static_cast<size_t>(n);
    f2sum += f2[n] + f2[kNfft4 + n];
    dif[i] = f2[n] - f2[half - n];
    sumsum[i] = f2[n] + f2[half - n] + f2[kNfft4 + n] + f2[kNfft4 - n];
    sumdif[i] = f2[n] + f2[half - n] - f2[kNfft4 + n] - f2[kNfft4 - n];
  }
  dif[0] *= 0.5;
  r[0] = (2.0 * f2sum - f2[0] + f2[half]) / kLpcNfft;
  const auto dot = [](const Row& a, const Row& b) {
    double s = 0.0;
    for (size_t k = 0; k < a.size(); ++k) s += a[k] * b[k];
    return s;
  };
  for (size_t j = 0; j < kLpcOrder / 2; ++j) r[1 + j * 2] = dot(t.cdif[j], dif);
  for (size_t j = 0; j < kLpcOrder / 4; ++j) r[2 + j * 4] = dot(t.csumdiff[j], sumdif);
  for (size_t j = 0; j < kLpcOrder / 4; ++j) r[4 + j * 4] = dot(t.csumsum[j], sumsum);
}

// Schur with C0[0] *= (1 + reg); rc truncated to f32 each step. reg is promoted before the add
// (J#10797: rounding the sum in f32 changes the solve on quiet, correlated input).
void ac2rcDbl(const double* corr, int order, float reg, float* rc) {
  std::array<double, kLpcOrder + 1> c0{}, c1{};
  std::copy_n(corr, order + 1, c0.begin());
  c0[0] *= 1.0 + static_cast<double>(reg);
  std::copy_n(c0.begin(), order + 1, c1.begin());
  std::fill_n(rc, order, 0.0f);
  for (int k = 0; k < order; ++k) {
    const auto k1 = static_cast<size_t>(k + 1);
    if (c0[k1] > c1[0]) {
      rc[k] = -1.0f;
      break;
    }
    if (c0[k1] < -c1[0]) {
      rc[k] = 1.0f;
      break;
    }
    if (c1[0] == 0.0) break;
    const double rcTmp = -c0[k1] / c1[0];
    rc[k] = static_cast<float>(rcTmp);
    for (int n = 0; n < order - k; ++n) {
      const auto a = static_cast<size_t>(n + k + 1), b = static_cast<size_t>(n);
      const double t1 = c0[a], t2 = c1[b];
      c0[a] = t1 + t2 * rcTmp;
      c1[b] = t2 + t1 * rcTmp;
    }
  }
}

void rc2a(const float* rc, int order, float* a) {
  std::fill(a + 1, a + order + 1, 0.0f);
  a[0] = 1.0f;
  for (int k = 0; k < order; ++k) {
    for (int n = 0; n < (k + 1) / 2; ++n) {
      const float t1 = a[n + 1], t2 = a[k - n];
      a[n + 1] = t1 + t2 * rc[k];
      a[k - n] = t2 + t1 * rc[k];
    }
    a[k + 1] = rc[k];
  }
}

constexpr float kMaxRcStable = 0.9995f;

bool lpcIsStable(const Lpc& a) {
  constexpr int order = kLpcOrder;
  if (a[order] * a[order] > kMaxRcStable) return false;
  std::array<double, order> a0{}, a1{};
  for (size_t i = 0; i < order; ++i) a0[i] = a[i + 1];
  for (size_t m = order - 1;;) {
    double den = 1.0 - a0[m] * a0[m];
    if (den == 0.0) return false;
    double inv = 1.0 / den;
    for (size_t k = 0; k < m; ++k) a1[k] = (a0[k] - a0[m] * a0[m - k - 1]) * inv;
    if (a1[m - 1] * a1[m - 1] > static_cast<double>(kMaxRcStable)) return false;
    if (m == 1) return true;
    --m;
    den = 1.0 - a1[m] * a1[m];
    if (den == 0.0) return false;
    inv = 1.0 / den;
    for (size_t k = 0; k < m; ++k) a0[k] = (a1[k] - a1[m] * a1[m - k - 1]) * inv;
    if (a0[m - 1] * a0[m - 1] > static_cast<double>(kMaxRcStable)) return false;
    if (m == 1) return true;
    --m;
  }
}

void lpcStabilize(Lpc& a) {
  for (int iter = 1; !lpcIsStable(a); ++iter) bweExpand(a, 1.0f - static_cast<float>(iter) * 0.001f);
}

// ---- silk_A2NLSF ----

constexpr int32_t kLsfCosTabQ12[129] = {
    8192,  8190,  8182,  8170,  8152,  8130,  8104,  8072,  8034,  7994,  7946,  7896,  7840,  7778,  7714,
    7644,  7568,  7490,  7406,  7318,  7226,  7128,  7026,  6922,  6812,  6698,  6580,  6458,  6332,  6204,
    6070,  5934,  5792,  5648,  5502,  5352,  5198,  5040,  4880,  4718,  4552,  4382,  4212,  4038,  3862,
    3684,  3502,  3320,  3136,  2948,  2760,  2570,  2378,  2186,  1990,  1794,  1598,  1400,  1202,  1002,
    802,   602,   402,   202,   0,     -202,  -402,  -602,  -802,  -1002, -1202, -1400, -1598, -1794, -1990,
    -2186, -2378, -2570, -2760, -2948, -3136, -3320, -3502, -3684, -3862, -4038, -4212, -4382, -4552, -4718,
    -4880, -5040, -5198, -5352, -5502, -5648, -5792, -5934, -6070, -6204, -6332, -6458, -6580, -6698, -6812,
    -6922, -7026, -7128, -7226, -7318, -7406, -7490, -7568, -7644, -7714, -7778, -7840, -7896, -7946, -7994,
    -8034, -8072, -8104, -8130, -8152, -8170, -8182, -8190, -8192,
};
constexpr int kBinDivSteps = 3, kMaxIterations = 16;

int32_t rshiftRound(int32_t a, int shift) { return shift == 1 ? (a >> 1) + (a & 1) : ((a >> (shift - 1)) + 1) >> 1; }
int32_t smlaww(int32_t a, int32_t b, int32_t c) {
  return static_cast<int32_t>(a + ((static_cast<int64_t>(b) * c) >> 16));
}
// The Rust release build wraps i32 arithmetic where it overflows; C++ signed overflow is undefined.
int32_t wrapMul(int32_t a, int32_t b) {
  return static_cast<int32_t>(utils::wrappingMul(static_cast<uint32_t>(a), static_cast<uint32_t>(b)));
}
int32_t wrapAdd(int32_t a, int32_t b) {
  return static_cast<int32_t>(utils::wrappingAdd(static_cast<uint32_t>(a), static_cast<uint32_t>(b)));
}
int32_t wrapSub(int32_t a, int32_t b) {
  return static_cast<int32_t>(utils::wrappingSub(static_cast<uint32_t>(a), static_cast<uint32_t>(b)));
}

void bwexpander32(int32_t* ar, int d, int32_t chirpQ16) {
  int32_t chirp = chirpQ16;
  const int32_t chirpMinusOne = chirpQ16 - 65536;
  for (int i = 0; i < d - 1; ++i) {
    ar[i] = static_cast<int32_t>((static_cast<int64_t>(chirp) * ar[i]) >> 16);
    chirp = wrapAdd(chirp, rshiftRound(wrapMul(chirp, chirpMinusOne), 16));
  }
  ar[d - 1] = static_cast<int32_t>((static_cast<int64_t>(chirp) * ar[d - 1]) >> 16);
}

void transPoly(int32_t* p, int dd) {
  for (int k = 2; k <= dd; ++k) {
    for (int n = dd; n > k; --n) p[n - 2] = wrapSub(p[n - 2], p[n]);
    p[k - 2] = wrapSub(p[k - 2], p[k] << 1);
  }
}

int32_t evalPoly(const int32_t* p, int32_t x, int dd) {
  const int32_t xQ16 = x << 4;
  int32_t y = p[dd];
  for (int n = dd - 1; n >= 0; --n) y = smlaww(p[n], y, xQ16);
  return y;
}

void a2nlsfInit(const int32_t* aQ16, int32_t* p, int32_t* q, int dd) {
  p[dd] = q[dd] = 1 << 16;
  for (int k = 0; k < dd; ++k) {
    p[k] = wrapSub(wrapSub(0, aQ16[dd - k - 1]), aQ16[dd + k]);
    q[k] = wrapAdd(wrapSub(0, aQ16[dd - k - 1]), aQ16[dd + k]);
  }
  for (int k = dd; k >= 1; --k) {
    p[k - 1] = wrapSub(p[k - 1], p[k]);
    q[k - 1] = wrapAdd(q[k - 1], q[k]);
  }
  transPoly(p, dd);
  transPoly(q, dd);
}

void silkA2nlsf(int32_t* nlsf, int32_t* aQ16, int d) {
  const int dd = d >> 1;
  std::array<int32_t, kLpcOrder / 2 + 1> p{}, q{};
  a2nlsfInit(aQ16, p.data(), q.data(), dd);
  const auto poly = [&](bool useQ) { return useQ ? q.data() : p.data(); };
  bool useQ = false;
  int32_t xlo = kLsfCosTabQ12[0];
  int32_t ylo = evalPoly(poly(useQ), xlo, dd);
  int rootIx = 0;
  if (ylo < 0) {
    nlsf[0] = 0;
    useQ = true;
    ylo = evalPoly(q.data(), xlo, dd);
    rootIx = 1;
  }
  int k = 1, i = 0;
  int32_t thr = 0;
  for (;;) {
    const int32_t xhi = kLsfCosTabQ12[k];
    int32_t yhi = evalPoly(poly(useQ), xhi, dd);
    if ((ylo <= 0 && yhi >= thr) || (ylo >= 0 && yhi <= -thr)) {
      thr = yhi == 0 ? 1 : 0;
      int32_t xloL = xlo, yloL = ylo, xhiL = xhi, ffrac = -256;
      for (int m = 0; m < kBinDivSteps; ++m) {
        const int32_t xmid = rshiftRound(xloL + xhiL, 1);
        const int32_t ymid = evalPoly(poly(useQ), xmid, dd);
        if ((yloL <= 0 && ymid >= 0) || (yloL >= 0 && ymid <= 0)) {
          xhiL = xmid;
          yhi = ymid;
        } else {
          xloL = xmid;
          yloL = ymid;
          ffrac += 128 >> m;
        }
      }
      if (std::abs(yloL) < 65536) {
        const int32_t den = yloL - yhi;
        const int32_t nom = (yloL << (8 - kBinDivSteps)) + (den >> 1);
        if (den != 0) ffrac += nom / den;
      } else {
        ffrac += yloL / ((yloL - yhi) >> (8 - kBinDivSteps));
      }
      nlsf[rootIx] = std::min(wrapAdd(k << 8, ffrac), 32767);
      if (++rootIx >= d) break;
      useQ = (rootIx & 1) != 0;
      xlo = kLsfCosTabQ12[k - 1];
      ylo = (1 - (rootIx & 2)) << 12;
    } else {
      ++k;
      xlo = xhi;
      ylo = yhi;
      thr = 0;
      if (k > 128) {
        if (++i > kMaxIterations) {
          nlsf[0] = (1 << 15) / (d + 1);
          for (int kk = 1; kk < d; ++kk) nlsf[kk] = nlsf[kk - 1] + nlsf[0];
          return;
        }
        bwexpander32(aQ16, d, 65536 - (1 << i));
        a2nlsfInit(aQ16, p.data(), q.data(), dd);
        useQ = false;
        xlo = kLsfCosTabQ12[0];
        ylo = evalPoly(p.data(), xlo, dd);
        if (ylo < 0) {
          nlsf[0] = 0;
          useQ = true;
          ylo = evalPoly(q.data(), xlo, dd);
          rootIx = 1;
        } else {
          rootIx = 0;
        }
        k = 1;
      }
    }
  }
}

}  // namespace

LpcBuf windowLpc20(const LpcBuf& in, bool useLongWin) noexcept {
  const LpcWindows& w = lpcWindows();
  LpcBuf out{};
  for (size_t i = 0; i < kWin120msLen; ++i) out[i] = in[i] * w.leading[i];
  constexpr size_t base = kLpcBufLen - kWin3LongLen;
  std::copy(in.begin() + kWin120msLen, in.begin() + base, out.begin() + kWin120msLen);
  const std::span<const float> win3 = useLongWin ? std::span<const float>(w.trailingLong) : w.trailingShort;
  for (size_t i = 0; i < win3.size(); ++i) out[base + i] = in[base + i] * win3[i];
  if (!useLongWin) std::fill(out.begin() + base + kWin3ShortLen, out.end(), 0.0f);
  return out;
}

void bweExpand(Lpc& a, float bwe) noexcept {
  float c = bwe;
  for (size_t i = 1; i <= kLpcOrder; ++i) {
    a[i] *= c;
    c *= bwe;
  }
}

Lpc lpcSolve(std::span<const double, kLpcOrder + 1> r) noexcept {
  std::array<float, kLpcOrder> rc{};
  Lpc a{};
  ac2rcDbl(r.data(), kLpcOrder, kLpcReg, rc.data());
  rc2a(rc.data(), kLpcOrder, a.data());
  return a;
}

void lpcAnalyzeUnexpanded(const LpcBuf& windowed, Lpc& a, PowerSpectrum& f2) noexcept {
  std::array<float, kLpcNfft> x{}, f{};
  std::copy(windowed.begin(), windowed.end(), x.begin());
  rfftForward(x, f);
  f2[0] = f[0] * f[0];
  f2[kLpcNfft / 2] = f[1] * f[1];
  for (size_t i = 1; i < kLpcNfft / 2; ++i) f2[i] = f[2 * i] * f[2 * i] + f[2 * i + 1] * f[2 * i + 1];
  std::array<double, kFLen> f2d{};
  std::copy(f2.begin(), f2.end(), f2d.begin());
  std::array<double, kLpcOrder + 1> r{};
  bruteDct(f2d.data(), r.data());
  a = lpcSolve(r);
}

void lpcAnalyze(const LpcBuf& windowed, Lpc& a, PowerSpectrum& f2) noexcept {
  lpcAnalyzeUnexpanded(windowed, a, f2);
  bweExpand(a, kLpcBwe);
}

Nlsf a2nlsf16(const Lpc& a) noexcept {
  std::array<int32_t, kLpcOrder> aQ16{}, lsfQ15{};
  for (size_t i = 0; i < kLpcOrder; ++i) aQ16[i] = rustCastI32(std::round(-a[i + 1] * 65536.0f));
  silkA2nlsf(lsfQ15.data(), aQ16.data(), kLpcOrder);
  Nlsf nlsf{};
  for (size_t i = 0; i < kLpcOrder; ++i) nlsf[i] = static_cast<float>(lsfQ15[i]) / 32768.0f * kPi;
  return nlsf;
}

std::array<Lpc, kNumSubfr> lpcInterpol(const Nlsf& lsf, std::span<const float> prevLsf, int interpolIdx,
                                       Nlsf& ilsf) noexcept {
  constexpr float kInterpol[2][4] = {{0.55f, 0.88f, 1.0f, 1.0f}, {0.3f, 0.65f, 0.95f, 1.0f}};
  const float* w = kInterpol[std::clamp(interpolIdx, 0, 1)];
  Nlsf prev = lsf;
  if (prevLsf.size() == kLpcOrder && prevLsf[kLpcOrder - 1] != 0.0f)
    std::copy(prevLsf.begin(), prevLsf.end(), prev.begin());
  std::array<Lpc, kNumSubfr> out{};
  for (size_t j = 0; j < kNumSubfr; ++j) {
    if (w[j] == 1.0f) ilsf = lsf;
    else
      for (size_t k = 0; k < kLpcOrder; ++k) ilsf[k] = (1.0f - w[j]) * prev[k] + w[j] * lsf[k];
    out[j] = nlsf2a(ilsf);
    out[j][0] = 1.0f;
    lpcStabilize(out[j]);
  }
  return out;
}

}  // namespace wa::voip::mlow
