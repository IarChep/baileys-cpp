// Port of whatsapp-rust wacore/src/voip/mlow/smpl_perc.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
#include "voip/mlow/analysis_perc.h"

#include <algorithm>
#include <cmath>
#include <vector>

#include "voip/mlow/common.h"
#include "voip/mlow/math.h"

namespace wa::voip::mlow {
namespace {

constexpr float kPi = 3.1415926535897f;

// ---- FFT ----

struct Cpx {
  float re = 0, im = 0;
};
Cpx add(Cpx a, Cpx b) { return {a.re + b.re, a.im + b.im}; }
Cpx mul(Cpx a, Cpx b) { return {a.re * b.re - a.im * b.im, a.re * b.im + a.im * b.re}; }

int smallestFactor(int n) {
  if (n % 2 == 0) return 2;
  for (int p = 3; p * p <= n; p += 2)
    if (n % p == 0) return p;
  return n;
}

// The Rust build computes cos and sin of one angle with sincosf.
Cpx expi(float ang) {
  Cpx c;
  m::sincosf(ang, c.im, c.re);
  return c;
}
Cpx combineTwiddle(int n, int k, int q, float sign) {
  return expi(sign * 2.0f * kPi * static_cast<float>(k) * static_cast<float>(q) / static_cast<float>(n));
}
Cpx baseTwiddle(int n, int k, int j, float sign) {
  const float angK = sign * 2.0f * kPi * static_cast<float>(k) / static_cast<float>(n);
  return expi(angK * static_cast<float>(j));
}

// The factorization chain from the top length down to a prime base, with every butterfly's twiddle.
struct Twiddles {
  struct Level {
    int n, p, m;
    std::vector<Cpx> tw;  // [k * p + q]
  };
  std::vector<Level> levels;
  int baseN = 1;
  std::vector<Cpx> base;  // [k * baseN + j]

  Twiddles(int top, float sign) {
    for (int n = top; n > 1;) {
      const int p = smallestFactor(n);
      if (p == n) {
        baseN = n;
        for (int k = 0; k < n; ++k)
          for (int j = 0; j < n; ++j) base.push_back(baseTwiddle(n, k, j, sign));
        break;
      }
      Level lvl{n, p, n / p, {}};
      for (int k = 0; k < n; ++k)
        for (int q = 0; q < p; ++q) lvl.tw.push_back(combineTwiddle(n, k, q, sign));
      levels.push_back(std::move(lvl));
      n /= p;
    }
  }
};

constexpr int kMaxM = kPercwNfft / 2, kMaxArena = 288 + 144 + 72 + 36 + 18 + 9;

// Mixed-radix Cooley-Tukey: p sub-DFTs of the decimated input, then the radix-p butterfly.
void fftRec(const Cpx* x, size_t stride, size_t depth, Cpx* out, Cpx* scratch, const Twiddles& tw) {
  if (depth >= tw.levels.size()) {
    const int n = tw.baseN;
    if (n <= 1) {
      out[0] = x[0];
      return;
    }
    for (int k = 0; k < n; ++k) {
      Cpx acc;
      for (int j = 0; j < n; ++j)
        acc = add(acc, mul(x[static_cast<size_t>(j) * stride], tw.base[static_cast<size_t>(k * n + j)]));
      out[k] = acc;
    }
    return;
  }
  const auto& lvl = tw.levels[depth];
  Cpx* sub = scratch;
  Cpx* rest = scratch + lvl.n;
  for (int q = 0; q < lvl.p; ++q)
    fftRec(x + static_cast<size_t>(q) * stride, stride * static_cast<size_t>(lvl.p), depth + 1, sub + q * lvl.m, rest,
           tw);
  for (int k = 0; k < lvl.n; ++k) {
    const int kmod = k % lvl.m;
    Cpx acc;
    for (int q = 0; q < lvl.p; ++q)
      acc = add(acc, mul(sub[q * lvl.m + kmod], lvl.tw[static_cast<size_t>(k * lvl.p + q)]));
    out[k] = acc;
  }
}

// One real transform of n = one complex transform of m = n / 2 plus a recombination.
struct RealFft {
  int n, m;
  std::vector<Cpx> wn;  // W_n^k for k < m
  Twiddles fwd, bwd;
  explicit RealFft(int len) : n(len), m(len / 2), fwd(len / 2, -1.0f), bwd(len / 2, 1.0f) {
    for (int k = 0; k < m; ++k) wn.push_back(combineTwiddle(n, k, 1, -1.0f));
  }
};

const RealFft& plan(size_t n) {
  static const RealFft k512(512), k576(kPercwNfft);  // ponytail: only the codec's two lengths
  return n == 512 ? k512 : k576;
}

}  // namespace

void rfftForward(std::span<const float> time, std::span<float> f) noexcept {
  const RealFft& p = plan(time.size());
  const int m = p.m;
  std::array<Cpx, kMaxM> z{}, zt{};
  std::array<Cpx, kMaxArena> arena{};
  for (int j = 0; j < m; ++j)
    z[static_cast<size_t>(j)] = {time[static_cast<size_t>(2 * j)], time[static_cast<size_t>(2 * j + 1)]};
  fftRec(z.data(), 1, 0, zt.data(), arena.data(), p.fwd);
  // X[k] = E[k] + W^k O[k], E and O the spectra of the even and odd samples.
  f[0] = zt[0].re + zt[0].im;
  f[1] = zt[0].re - zt[0].im;
  for (int k = 1; k < m; ++k) {
    const Cpx a = zt[static_cast<size_t>(k)], b = zt[static_cast<size_t>(m - k)];
    const float eRe = 0.5f * (a.re + b.re), eIm = 0.5f * (a.im - b.im);
    const float oRe = 0.5f * (a.im + b.im), oIm = 0.5f * (b.re - a.re);
    const Cpx w = p.wn[static_cast<size_t>(k)];
    f[static_cast<size_t>(2 * k)] = eRe + (oRe * w.re - oIm * w.im);
    f[static_cast<size_t>(2 * k + 1)] = eIm + (oRe * w.im + oIm * w.re);
  }
}

void rfftBackward(std::span<const float> f, std::span<float> time) noexcept {
  const RealFft& p = plan(f.size());
  const int m = p.m;
  std::array<Cpx, kMaxM> z{}, zt{};
  std::array<Cpx, kMaxArena> arena{};
  z[0] = {0.5f * (f[0] + f[1]), 0.5f * (f[0] - f[1])};
  for (int k = 1; k < m; ++k) {
    const auto u = static_cast<size_t>(k), v = static_cast<size_t>(m - k);
    const float aRe = f[2 * u], aIm = f[2 * u + 1], cRe = f[2 * v], cIm = -f[2 * v + 1];
    const float eRe = 0.5f * (aRe + cRe), eIm = 0.5f * (aIm + cIm);
    const float dRe = 0.5f * (aRe - cRe), dIm = 0.5f * (aIm - cIm);
    const Cpx w = p.wn[u];
    const float oRe = dRe * w.re + dIm * w.im, oIm = dIm * w.re - dRe * w.im;
    z[u] = {eRe - oIm, eIm + oRe};
  }
  fftRec(z.data(), 1, 0, zt.data(), arena.data(), p.bwd);
  for (int j = 0; j < m; ++j) {
    time[static_cast<size_t>(2 * j)] = 2.0f * zt[static_cast<size_t>(j)].re;
    time[static_cast<size_t>(2 * j + 1)] = 2.0f * zt[static_cast<size_t>(j)].im;
  }
}

// ---- perceptual model ----

namespace {

constexpr float kPercwFsKhz = 16.0f, kPercMaskSmth = 0.1158f, kPercMelFcHz = 320.0f;
constexpr int kWinnextWbLen = 32, kWinnextWbLongLen = 64, kWin3ShortLen = 32, kWin3LongLen = 64;
constexpr int kWinprevPercLen = 192, kPercWin110msLen = 192, kPercWin120msLen = 352;

// win[i] = sin or cos((i + 1) / (N + 1) * pi / 2).
template <size_t N>
std::array<float, N> sinWin() {
  std::array<float, N> w{};
  for (size_t i = 0; i < N; ++i)
    w[i] = m::sinf((static_cast<float>(i) + 1.0f) / (static_cast<float>(N) + 1.0f) * kPi / 2.0f);
  return w;
}
template <size_t N>
std::array<float, N> cosWin() {
  std::array<float, N> w{};
  for (size_t i = 0; i < N; ++i)
    w[i] = m::cosf((static_cast<float>(i) + 1.0f) / (static_cast<float>(N) + 1.0f) * kPi / 2.0f);
  return w;
}

struct PercTables {
  std::array<float, kPercWin110msLen> win110 = sinWin<kPercWin110msLen>();
  std::array<float, kPercWin120msLen> win120 = sinWin<kPercWin120msLen>();
  std::array<float, kWin3ShortLen> win3Short = cosWin<kWin3ShortLen>();
  std::array<float, kWin3LongLen> win3Long = cosWin<kWin3LongLen>();
  std::array<float, kPercwNfft / 2 + 1> smthcoef{};  // per-bin mel-width smoothing
  PercTables() {
    const float fsStep = (kPercwFsKhz * 1000.0f) / static_cast<float>(kPercwNfft);
    for (size_t i = 0; i < smthcoef.size(); ++i) {
      const float w = kPercMaskSmth * (fsStep * static_cast<float>(i) + kPercMelFcHz) / fsStep;
      smthcoef[i] = w / (w + 1.0f);
    }
  }
};
const PercTables& percTables() {
  static const PercTables t;
  return t;
}

void windowPerc(const float* in, float* out, int len, int frameMs, bool useLongWin) {
  const PercTables& t = percTables();
  const int win1len = frameMs == 10 ? kPercWin110msLen : kPercWin120msLen;
  const float* win1 = frameMs == 10 ? t.win110.data() : t.win120.data();
  const int win3len = useLongWin ? kWin3LongLen : kWin3ShortLen;
  const float* win3 = useLongWin ? t.win3Long.data() : t.win3Short.data();
  for (int i = 0; i < win1len; ++i) out[i] = win1[i] * in[i];
  std::copy(in + win1len, in + len - kWin3LongLen, out + win1len);
  for (int i = 0; i < win3len; ++i) out[len - kWin3LongLen + i] = win3[i] * in[len - kWin3LongLen + i];
  if (!useLongWin) std::fill(out + len - kWin3LongLen + kWin3ShortLen, out + len, 0.0f);
}

// The bidirectional masking smooth across the power spectrum.
void smthFilt(float* f, const float* coef) {
  constexpr int half = kPercwNfft / 2;
  float s = f[0];
  for (int i = 1; i < half; ++i) {
    const float x = f[2 * i];
    s = x + coef[i] * (s - x);
    f[2 * i] = s;
  }
  f[1] = f[1] + coef[half] * (s - f[1]);
  s = f[1];
  for (int i = half - 1; i > 0; --i) {
    const float x = f[2 * i];
    s = x + coef[i] * (s - x);
    f[2 * i] = s;
  }
  f[0] = f[0] + coef[0] * (s - f[0]);
}

void ac2rcDbl(const double* corr, int order, double reg, float* rc) {
  std::array<double, kPercMaxLResp> c0{}, c1{};
  std::copy_n(corr, order + 1, c0.begin());
  c0[0] *= 1.0 + reg;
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

float sigmoid(float x) {
  if (x > 80.0f) return 1.0f;
  if (x < -80.0f) return 0.0f;
  return 1.0f / (1.0f + m::expf(-x));
}

}  // namespace

void percModel(PercModelState& st, std::span<const float> xsubfr, int frameMs, bool isLastSubfr,
               std::span<float> r) noexcept {
  const auto xlen = static_cast<int>(xsubfr.size());
  // Drop the consumed front, keep the tail, append the subframe.
  const int srcOff = xlen - (kWinnextWbLongLen - kWinnextWbLen);
  const int keep = kPercwNfft - xlen;
  std::copy(st.buf.begin() + srcOff, st.buf.begin() + srcOff + keep, st.buf.begin());
  std::copy(xsubfr.begin(), xsubfr.end(), st.buf.begin() + keep);

  const int winlen = kWinprevPercLen + frameMs * 16 + kWin3LongLen;
  const int skip = kPercwNfft - winlen;
  std::array<float, kPercwNfft> win{}, f{};
  windowPerc(st.buf.data() + skip, win.data() + skip, winlen, frameMs, !isLastSubfr);
  rfftForward(win, f);
  f[0] = f[0] * f[0];
  f[1] = f[1] * f[1];
  for (size_t i = 1; i < kPercwNfft / 2; ++i) {
    f[2 * i] = f[2 * i] * f[2 * i] + f[2 * i + 1] * f[2 * i + 1];
    f[2 * i + 1] = 0.0f;
  }
  smthFilt(f.data(), percTables().smthcoef.data());
  rfftBackward(f, win);
  const float sc = 1.0f / static_cast<float>(kPercwNfft);
  for (size_t i = 0; i < r.size(); ++i) r[i] = win[i] * sc;
}

void percAc2a(std::span<const float> r, float percEmph, int percRespLen, float reg, std::span<float> a) noexcept {
  // smpl_filt_ma2 on r[1..] with b = {pe, 1 + pe^2, pe} and state {r[0], r[1]}.
  const float b[3] = {percEmph, 1.0f + percEmph * percEmph, percEmph};
  const float* x = r.data() + 1;
  const int n = percRespLen;
  std::array<float, kPercMaxLResp> y{};
  if (b[0] == 1.0f) {
    for (int i = 1; i < n; ++i) y[static_cast<size_t>(i)] = x[i] + b[1] * x[i - 1];
  } else {
    for (int i = 0; i < n; ++i) y[static_cast<size_t>(i)] = x[i] * b[0];
    for (int i = 1; i < n; ++i) y[static_cast<size_t>(i)] += b[1] * x[i - 1];
  }
  for (int i = 2; i < n; ++i) y[static_cast<size_t>(i)] += b[2] * x[i - 2];
  y[0] = b[0] * x[0] + b[1] * r[0] + b[2] * r[1];
  y[1] += b[2] * r[0];

  std::array<double, kPercMaxLResp> corr{};
  for (int i = 0; i < n; ++i) corr[static_cast<size_t>(i)] = y[static_cast<size_t>(i)];
  std::array<float, kPercMaxLResp> rc{};
  ac2rcDbl(corr.data(), n - 1, reg, rc.data());
  rc2a(rc.data(), n - 1, a.data());
}

// ---- bitrate controller ----

namespace {

constexpr float kRateControlModel[4][2][8] = {
    {{5.166876656946171f, -8.981699804753452f, 0.07280811614105594f, 0.1301196310618402f, -0.01597680442864421f,
      1.7601470147884113f, -3.8161195433141755f, 0.3038629198331684f},
     {-71.71229978402292f, 14.197572549553076f, -0.9863630205846172f, 0.032124893286072924f, -0.0003538411576874928f,
      1.803705259861388e-11f, 10.0f, 1.2454667523627154f}},
    {{32.5371190670542f, -41.270234279452104f, 10.490270829170875f, -1.102121269442237f, 0.03848319274046071f,
      3.405326741403831f, -5.102658181889428f, 0.2141935195026695f},
     {-177.10486363500775f, 43.952329593498376f, -3.7049735533247454f, 0.14239771116996938f, -0.001919963993993193f,
      7.953695588409639e-6f, 5.220317075476664f, 0.6435364076926223f}},
    {{-79.2663194911617f, 45.00981883522089f, -10.063311543498518f, 1.2311531056576501f, -0.06023559069137118f,
      0.059204788212259364f, 3.033961466462233f, 1.0111383197827808f},
     {-122.04861900525415f, 31.62096398905459f, -2.613237037423586f, 0.10050433143234094f, -0.0013233009240188039f,
      2.14859438836692e-7f, 1.9077791307787761f, 0.7059420500333776f}},
    {{-182.64255084224325f, 122.90780796179816f, -31.308790671748525f, 3.7850563849431462f, -0.1750480676903051f,
      0.05399618467364628f, 3.009451055091342f, 1.1243365512229038f},
     {-132.4565456943888f, 34.361297004632966f, -2.7956546289118887f, 0.10428149547078584f, -0.001322667891395693f,
      2.678747426340249e-6f, 6.9940208056381925f, 0.7551244069345737f}},
};
constexpr uint16_t kRateControlThrs[4][2] = {{7500, 10000}, {4500, 5750}, {4000, 5000}, {4000, 4750}};
constexpr uint8_t kMaxPulsesPerFrame[2][3] = {{80, 160, 160}, {16, 32, 32}};  // [lowRate][bg, uv, v]
constexpr float kRateContScale = 26.0f, kE = 2.7182818284590f;

float bitrate2pulses(float rateKbps, const float* c) {
  return c[0] + c[1] * rateKbps + c[2] * rateKbps * rateKbps + c[3] * m::powf(rateKbps, 3.0f) +
         c[4] * m::powf(rateKbps, 4.0f) + c[5] * m::powf(kE, (rateKbps - c[6]) * c[7]);
}

float bitrate2pulsesHrFec(float rateKbps, const float* c, float onePulseRateBps) {
  constexpr float kThresKbps = 9.0f;  // only compensate below this
  if (rateKbps >= kThresKbps) return bitrate2pulses(rateKbps, c);
  if (onePulseRateBps >= kThresKbps * 1000.0f) return 1.0f;
  const float pulsesThres = bitrate2pulses(kThresKbps, c);
  const float sc = (kThresKbps - rateKbps) / (kThresKbps - onePulseRateBps / 1000.0f);
  return pulsesThres - sc * (pulsesThres - 1.0f);
}

}  // namespace

BitrateController::Out BitrateController::control(const BitrateControllerInputs& enc, int dtxSidFrame,
                                                  int codedAsActiveVoice, float spActProb, float nonflatness,
                                                  float voicingStrength, int voiced, float wnrg, float wnrgNext,
                                                  int lowRate, int framelen, int subfrlen) noexcept {
  int bweBitrate = 0;
  if (enc.internalSampleRate > 16000) {
    bweBitrate += lowRate != 0 ? 450 : 750;
    bweBitrate += enc.payloadSizeMs == 10 ? 450 : 0;
  }
  rateContWnrgSmth_ += 0.6f * (wnrg - rateContWnrgSmth_);
  const int framelenIdx = enc.payloadSizeMs == 10 ? 0 : enc.payloadSizeMs == 20 ? 1 : enc.payloadSizeMs == 60 ? 2 : 3;
  Out out;
  // C precedence: `IDX_FEC + (fec == 0) || (fec == main)`.
  const int startR = (enc.fecBitRate == 0 ? 1 : 0) != 0 || enc.fecBitRate == enc.mainBitRate ? 1 : 0;
  const int lrIdx = lowRate != 0 ? 0 : 1;
  for (int r = startR; r <= 1; ++r) {
    const auto ri = static_cast<size_t>(r);
    float bitRate = static_cast<float>(r == 0 ? enc.fecBitRate : enc.mainBitRate);
    bitRate = rustMin(bitRate, 30000.0f);  // don't extrapolate the target curves
    float rateKbps = (bitRate - static_cast<float>(bweBitrate)) / 1000.0f;
    if (lowRate == 0) {
      switch (enc.complexity) {
        case 1:
        case 2: rateKbps *= 0.9900990f; break;
        case 3:
        case 4: rateKbps *= 1.0101010f; break;
        default: rateKbps *= 1.0f; break;
      }
    }
    float target = 0;
    const auto thrs = static_cast<float>(kRateControlThrs[framelenIdx][lrIdx]);
    if (bitRate - static_cast<float>(bweBitrate) < thrs) {
      target = 1.0f;
    } else {
      const float* coeff = kRateControlModel[framelenIdx][lrIdx];
      target = r == 0 && lowRate == 0 && enc.useFecRateCompensation != 0
                   ? rustMax(bitrate2pulsesHrFec(rateKbps, coeff, thrs), 1.0f)
                   : rustMax(bitrate2pulses(rateKbps, coeff), 1.0f);
    }
    const float relPulserate = target / 16.0f * (320.0f / static_cast<float>(framelen));
    const float relLog = m::logf(relPulserate);
    if (rateContBitrate_[ri] != bitRate) {
      rateContBitrateScale_[ri] = kRateContScale * relPulserate * (1.0f + 0.4f * relLog * relLog);
      rateContBitrate_[ri] = bitRate;
    }
    const int numsubfrs = framelen / subfrlen;
    int mpps = 1 + rustCastI32(std::round(target * (1.0f + 0.5f) / static_cast<float>(numsubfrs)));
    if (enc.useDtx != 0 && dtxSidFrame != 0) {
      mpps = 0;
    } else {
      mpps = rustCastI32(std::round(static_cast<float>(mpps) * (0.5f + 0.5f * std::sqrt(spActProb + 1e-12f))));
      const int frameType = codedAsActiveVoice == 0 ? 0 : voiced == 1 ? 2 : 1;
      const int maxPulses = kMaxPulsesPerFrame[lowRate != 0 ? 1 : 0][frameType] * framelen / 320;
      mpps = std::min(mpps, maxPulses / numsubfrs);  // don't overshoot the PDF
    }
    out.maxPulsesPerSubfr[ri] = static_cast<int16_t>(mpps);

    float imp = (wnrg + 0.01f * wnrgNext) / (rateContWnrgSmth_ + 0.02f * wnrgNext + 1e-12f);
    if (voiced != 0) {
      if (bitRate <= 9000.0f) imp = std::sqrt(imp + 1e-12f);
    } else {
      imp *= 0.9f + 0.3f * sigmoid(nonflatness - 2.0f);
      imp *= 0.8f;
    }
    if (voiced != prevVoiced_) imp *= 1.1f;
    imp *= 0.9f + 0.3f * 1.0f / (1.0f + 25.0f * voicingStrength * voicingStrength);
    float impFactor = enc.subFrameImportanceFactor;
    if (impFactor <= 1.0f) {
      imp *= (1.0f - impFactor) + impFactor * std::sqrt(spActProb + 1e-12f);
    } else if (impFactor <= 2.0f) {
      impFactor -= 1.0f;
      imp *= (1.0f - impFactor) + impFactor * spActProb;
    } else {
      impFactor -= 2.0f;
      imp *= (1.0f - impFactor) + impFactor * spActProb * spActProb;
    }
    imp *= adjustmentFactor_[ri] * rateContBitrateScale_[ri];
    out.subfrImportance[ri] = imp;
    prevVoiced_ = voiced;
  }
  return out;
}

}  // namespace wa::voip::mlow
