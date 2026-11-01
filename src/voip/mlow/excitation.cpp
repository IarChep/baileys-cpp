// Ports of whatsapp-rust wacore/src/voip/mlow/{smpl_gennoise,smpl_celpdec}.rs @ 0d1373a8
// (João Lucas de Oliveira Lopes, MIT).
#include "voip/mlow/excitation.h"

#include <algorithm>
#include <cmath>

#include "utils/wrapping.h"
#include "voip/mlow/common.h"
#include "voip/mlow/math.h"
#include "voip/mlow/tables.h"

namespace wa::voip::mlow {
namespace {

// ---- smpl_gennoise.rs ----

constexpr int kCorrOrder = 2, kDctOrder = 16, kCelpFsKhz = 16;
constexpr float kPi = 3.1415926535897f;
constexpr float kVNoiseGain = 0.35f, kUvNoiseGain = 0.8f, kUvFcornerHz = 800.0f;
constexpr float kEnvSmthV = 0.95f, kEnvSmthUv = 0.995f, kEnvSmthUvV = 0.99f;
constexpr float kResNrgBias = 3.1622776e-9f;

// smpl_RAND: 907633515 + (u32)seed * 196314165, wrapping.
int32_t rand(int32_t seed) {
  return static_cast<int32_t>(
      utils::wrappingAdd(907633515u, utils::wrappingMul(static_cast<uint32_t>(seed), 196314165u)));
}

float sigmoid(float x) {
  if (x > 80.0f) return 1.0f;
  if (x < -80.0f) return 0.0f;
  return 1.0f / (1.0f + m::expf(-x));
}

float sumSq(const float* x, int n) {
  float r = 0.0f;
  for (int i = 0; i < n; ++i) r += x[i] * x[i];
  return r;
}

// Four bit-rotated white pulses per draw, scaled by 8.1e-10.
void genRandPulses(float* noise, int l, int32_t& seed) {
  constexpr float kSc = 8.1e-10f;
  int i = 0;
  for (; i + 3 < l; i += 4) {
    seed = rand(seed);
    const auto s = static_cast<uint32_t>(seed);
    noise[i] = kSc * static_cast<float>(seed);
    noise[i + 1] = kSc * static_cast<float>(static_cast<int32_t>(s << 8));
    noise[i + 2] = kSc * static_cast<float>(static_cast<int32_t>(s << 16));
    noise[i + 3] = kSc * static_cast<float>(static_cast<int32_t>(s << 24));
  }
  for (; i < l; ++i) {
    seed = rand(seed);
    noise[i] = kSc * static_cast<float>(seed);
  }
}

// Squared-signal smoothing envelope, 4 wide.
void getEnv(const float* exc, int len, float smth, float& smthState, float* env) {
  smth *= smth;
  float state = smthState + 1e-8f;
  state *= state;
  const float gain = 1.0f - smth, smth2 = smth * smth, gainSmth = gain * smth;
  for (int i = 0; i + 3 < len; i += 4) {
    const float t0 = exc[i] * exc[i] + exc[i + 1] * exc[i + 1];
    const float t1 = exc[i + 2] * exc[i + 2] + exc[i + 3] * exc[i + 3];
    const float y1 = gain * t1 + gainSmth * t0 + smth2 * state;
    const float y0 = gain * t0 + smth * state;
    env[i] = std::sqrt(y0);
    env[i + 1] = env[i];
    env[i + 2] = std::sqrt(y1);
    env[i + 3] = env[i + 2];
    state = y1;
  }
  smthState = env[len - 1];
}

// A decaying envelope when there is no excitation. Writes env[len] too (Rust: inside its 160 array).
void getEnv0(int len, float smth, float& smthState, float* env) {
  const float smth2 = smth * smth;
  env[0] = (smthState + 1e-8f) * smth;
  env[1] = env[0];
  for (int i = 2; i + 2 < len; i += 4) {
    env[i + 2] = env[i - 1] * smth2;
    env[i + 3] = env[i + 2];
    env[i] = env[i - 1] * smth;
    env[i + 1] = env[i];
  }
  env[len - 2] = env[len - 3] * smth;
  env[len - 1] = env[len - 2];
  smthState = env[len - 1];
}

void filtMa1(const float* x, int n, const float* coef, float& state, float* y) {
  if (coef[0] == 1.0f) {
    for (int k = 1; k < n; ++k) y[k] = x[k] + coef[1] * x[k - 1];
  } else {
    for (int k = 0; k < n; ++k) y[k] = coef[0] * x[k];
    for (int k = 1; k < n; ++k) y[k] += coef[1] * x[k - 1];
  }
  y[0] = coef[0] * x[0] + coef[1] * state;
  state = x[n - 1];
}

void filtAr1(const float* x, int n, const float* coef, float& state, float* y) {
  const float ar1 = -coef[1];
  float ytmp = state;
  for (int i = 0; i < n; ++i) {
    ytmp = x[i] + ytmp * ar1;
    y[i] = ytmp;
  }
  state = ytmp;
}

void filtArma1(const float* x, int n, const float* coefMa, const float* coefAr, std::array<float, 2>& state, float* y) {
  std::array<float, kNoiseMaxSfLen> tmp{};
  filtMa1(x, n, coefMa, state[0], tmp.data());
  filtAr1(tmp.data(), n, coefAr, state[1], y);
}

void filtMa2(const float* x, int n, const float* coef, std::array<float, 2>& state, float* y) {
  if (coef[0] == 1.0f) {
    for (int i = 1; i < n; ++i) y[i] = x[i] + coef[1] * x[i - 1];
  } else {
    for (int i = 0; i < n; ++i) y[i] = coef[0] * x[i];
    for (int i = 1; i < n; ++i) y[i] += coef[1] * x[i - 1];
  }
  for (int i = 2; i < n; ++i) y[i] += coef[2] * x[i - 2];
  y[0] = coef[0] * x[0] + coef[1] * state[0] + coef[2] * state[1];
  y[1] += coef[2] * state[0];
  state[0] = x[n - 1];
  state[1] = x[n - 2];
}

// A 3-tap autocorrelation into a 3-tap MA (spectral factorization).
void specFact2(const std::array<float, 3>& cIn, std::array<float, 3>& a) {
  std::array<float, 3> c = cIn;
  c[0] += 1e-30f;
  const float invC0 = 1.0f / c[0];
  float r2 = c[2] * invC0;
  float r1 = c[1] / (c[0] * (1.0f + r2));
  for (int it = 0; it < 2; ++it) {
    const float v0 = 1.0f + r1 * r1 + r2 * r2, v1 = r1 + r1 * r2;
    float s = -2.0f / v0;
    const float da0 = s * r1, da1 = s * r2;
    s = v0 * invC0;
    const float e1 = s * c[1] - v1, e2 = s * c[2] - r2;
    const float r0 = 2.0f * r1 + v0 * da0, r3 = 2.0f * r2 + v0 * da1;
    float rr00 = r0 * r0, rr01 = r0 * r3, rr11 = r3 * r3;
    const float rcap1 = 1.0f + r2 + v1 * da0, r4 = r1 + v1 * da1;
    rr00 += rcap1 * rcap1;
    rr01 += rcap1 * r4;
    rr11 += r4 * r4;
    float re0 = rcap1 * e1, re1 = r4 * e1;
    const float r2c = r2 * da0, r5 = 1.0f + r2 * da1;
    rr00 += r2c * r2c;
    rr01 += r2c * r5;
    rr11 += r5 * r5;
    re0 += r2c * e2;
    re1 += r5 * e2;
    s = rr00 * rr11 - rr01 * rr01;
    if (s < 1e-4f) break;
    s = 1.0f / s;
    r1 += (rr11 * re0 - rr01 * re1) * s;
    r2 += (-rr01 * re0 + rr00 * re1) * s;
  }
  const float sc = std::sqrt(c[0] / (1.0f + r1 * r1 + r2 * r2));
  a = {sc, sc * r1, sc * r2};
}

// dct[j][i], the Rust build folds these cos calls at compile time: cos in double, rounded once.
using Dct = std::array<std::array<float, kDctOrder>, kCorrOrder + 1>;
struct NoiseDct {
  Dct m{};
  NoiseDct() {
    const float sc = 1.0f / std::sqrt(static_cast<float>(kDctOrder));
    for (int i = 0; i < kDctOrder; ++i) {
      const float dOmega = ((0.5f + static_cast<float>(i)) * kPi) / static_cast<float>(kDctOrder);
      float omega = 0.0f;
      for (int j = 0; j <= kCorrOrder; ++j) {
        m[static_cast<size_t>(j)][static_cast<size_t>(i)] = static_cast<float>(wa::voip::mlow::m::cos(omega)) * sc;
        omega += dOmega;
      }
    }
  }
};
const Dct& noiseDct() {
  static const NoiseDct d;
  return d.m;
}

constexpr float kCoefMaV[3] = {0.25f, -0.496f, 0.25f};

// HP-shape the unvoiced noise (the corner climbs when lsf[0..1] are close) and add it in.
void addNoiseUv(NoiseGenerator& ng, float* noiseUv, int l, std::span<const float> lsf, float nrgRatio, float* noise) {
  const float lsfHz = 16000.0f * (lsf[0] + lsf[1]) / (4.0f * kPi);
  const float minUvFcornerHz = lsfHz * 3.0f * sigmoid(0.2f / (lsf[1] - lsf[0] + 1e-30f) - 3.0f);
  float fc = kUvFcornerHz * rustMin(0.6f + 0.4f * nrgRatio, 1.0f);
  fc = rustMax(fc, minUvFcornerHz);
  fc = rustMin(fc, 1500.0f);
  const float coefTmp = 6.0f * fc / 16000.0f;
  const float coefMaUv[2] = {(1.0f - 0.5f * coefTmp) * kUvNoiseGain, -((1.0f - 0.5f * coefTmp) * kUvNoiseGain)};
  const float coefArUv[2] = {1.0f, -1.0f + coefTmp};
  std::array<float, kNoiseMaxSfLen> filtered{};
  filtArma1(noiseUv, l, coefMaUv, coefArUv, ng.outStateUv, filtered.data());
  std::copy_n(filtered.begin(), l, noiseUv);
  for (int i = 0; i < l; ++i) noise[i] += noiseUv[i];
}

}  // namespace

float normalizedBitrate(int numPulses, int frameLength16) noexcept {
  const float pulsesPer20ms = static_cast<float>(numPulses * frameLength16) / (20.0f * 16.0f);
  return sigmoid(1.4f * m::log2f(pulsesPer20ms + 1.0f) - 6.5f);
}

float decodeResNrg(int nrgresFrameDbqQ14, int fcbSubfrLen) noexcept {
  const float exp = 0.1f * (static_cast<float>(nrgresFrameDbqQ14) / static_cast<float>(1 << 14));
  float resnrg = m::powf(10.0f, exp) - kResNrgBias;
  if (resnrg < 0.0f) resnrg = 0.0f;
  return resnrg * static_cast<float>(fcbSubfrLen);
}

void genNoise(NoiseGenerator& ng, std::span<const float> excLpc, int l, bool voiced, int numPulses, float nrgres,
              int fcbgIdx, std::span<const float> lsf, float normalizedBitrate, std::span<const float> fcbgainsUv,
              std::span<float, kNoiseMaxSfLen> noise) noexcept {
  l = std::clamp(l, 4, kNoiseMaxSfLen - 4);
  const float* exc = excLpc.data();
  float nrgRatio = 1.0f;
  std::array<float, kNoiseMaxSfLen> noiseUv{}, noiseV{}, noiseV2{}, env{};

  if (voiced) {
    std::array<float, kCorrOrder + 1> corrs{}, c{}, ctgt{};
    for (int i = 0; i <= kCorrOrder; ++i) {
      float acc = 0.0f;
      for (int k = 0; k < l - i; ++k) acc += exc[k] * exc[k + i];
      corrs[static_cast<size_t>(i)] = acc;
    }
    corrs[0] += 1e-12f;
    const float corrSmthCoef = l == kCelpFsKhz * 10 ? 0.4f : 0.16f;
    for (size_t i = 0; i <= kCorrOrder; ++i) ng.corrSmth[i] += corrSmthCoef * (corrs[i] - ng.corrSmth[i]);
    const float scale = kVNoiseGain * kVNoiseGain * corrs[0] / ng.corrSmth[0];
    for (size_t i = 0; i <= kCorrOrder; ++i) c[i] = ng.corrSmth[i] * scale;
    c[1] *= 2.0f;
    c[2] *= 2.0f;

    const Dct& dct = noiseDct();
    std::array<float, kDctOrder> f2{}, f2Tgt{};
    for (size_t i = 0; i < kDctOrder; ++i) f2[i] = dct[0][i] * c[0];
    for (size_t j = 1; j <= kCorrOrder; ++j)
      for (size_t i = 0; i < kDctOrder; ++i) f2[i] += dct[j][i] * c[j];
    float mx = f2[0];
    for (size_t i = 1; i < kDctOrder; ++i)
      if (f2[i] > mx) mx = f2[i];
    mx *= 1.5f;
    for (size_t i = 0; i < kDctOrder; ++i) f2Tgt[i] = mx - f2[i];
    for (size_t i = 0; i <= kCorrOrder; ++i) {
      float acc = 0.0f;
      for (size_t k = 0; k < kDctOrder; ++k) acc += dct[i][k] * f2Tgt[k];
      ctgt[i] = acc;
    }
    genRandPulses(noiseV.data(), l, ng.randSeed);
    if (!ng.prevVoiced) ng.envSmth = ng.envLast;
    getEnv(exc, l, kEnvSmthV, ng.envSmth, env.data());
    for (int i = 0; i < l; ++i) noiseV[static_cast<size_t>(i)] *= env[static_cast<size_t>(i)];
    const float inv = 1.0f / (sumSq(noiseV.data(), l) + 1e-12f);
    for (float& v : ctgt) v *= inv;
    std::array<float, 3> coefMa{};
    specFact2(ctgt, coefMa);
    filtMa2(noiseV.data(), l, coefMa.data(), ng.shapeState, noiseV2.data());

    if (!ng.prevVoiced) {
      genRandPulses(noiseUv.data(), l, ng.randSeed);
      float envVal = ng.envLast * kEnvSmthUvV;
      for (int i = 0; i < l; i += 2) {
        noiseUv[static_cast<size_t>(i)] *= envVal;
        noiseUv[static_cast<size_t>(i + 1)] *= envVal * kEnvSmthUvV;
        envVal *= kEnvSmthUvV * kEnvSmthUvV;
      }
    } else if (ng.sinceUnvoiced < 2) {
      std::fill_n(noiseUv.begin(), l, 0.0f);
    }
    ng.envLast = env[static_cast<size_t>(l - 1)];
  } else {
    ng.corrSmth = {};
    ng.shapeState = {};
    std::fill_n(noiseV2.begin(), l, 0.0f);
    float nrgTgt = 0;
    if (numPulses > 0) {
      nrgRatio = sumSq(exc, l) / (nrgres + 1e-20f);
      const float hardness = 10.0f + 20.0f * normalizedBitrate;
      nrgTgt = nrgres * m::logf(m::expf(hardness * (1.0f - nrgRatio)) + 1.0f) / hardness;
      getEnv(exc, l, kEnvSmthUv, ng.envSmth, env.data());
    } else {
      nrgRatio = 0.0f;
      nrgTgt = nrgres;
      getEnv0(l, kEnvSmthUv, ng.envSmth, env.data());
    }
    float scale = 1.0f / static_cast<float>(l);
    nrgTgt = nrgTgt * scale + 1e-30f;
    const float nrgEnv = sumSq(env.data(), l) * scale;
    float f = std::sqrt(nrgTgt);
    float g = std::sqrt(nrgTgt / nrgEnv);
    const float ge = g * env[0];
    const float envLast = ng.envLast;
    if (envLast < rustMin(f, ge)) {
      if (f < ge) g = 0.0f;
      else f = 0.0f;
    } else if (envLast > rustMax(f, ge)) {
      if (f > ge) g = 0.0f;
      else f = 0.0f;
    } else {
      float sumEnv = 0.0f;
      for (int i = 0; i < l; ++i) sumEnv += env[static_cast<size_t>(i)];
      sumEnv *= scale;
      const float a = nrgEnv + env[0] * env[0] - 2.0f * sumEnv * env[0];
      const float b = 2.0f * envLast * (sumEnv - env[0]);
      const float cc = envLast * envLast - nrgTgt;
      float tmp = b * b - 4.0f * a * cc;
      if (tmp < 1e-35f || a < 1e-25f) {
        f = g = 0.0f;
      } else {
        tmp = std::sqrt(tmp);
        scale = 0.5f / a;
        g = (-b + tmp) * scale;
        f = envLast - env[0] * g;
        if (f < 0.0f) {
          g = (-b - tmp) * scale;
          f = envLast - env[0] * g;
        }
      }
    }
    genRandPulses(noiseUv.data(), l, ng.randSeed);
    const size_t last = static_cast<size_t>(l - 1);
    if (numPulses > 0) {
      const float maxVal =
          (fcbgIdx >= 0 && static_cast<size_t>(fcbgIdx) < fcbgainsUv.size() ? fcbgainsUv[static_cast<size_t>(fcbgIdx)]
                                                                            : 0.0f) *
          0.5f;
      for (int i = 0; i < l; ++i) {
        const auto k = static_cast<size_t>(i);
        if (exc[i] == 0.0f) noiseUv[k] *= rustMin(f + g * env[k], maxVal);
        else noiseUv[k] = 0.0f;
      }
      ng.envLast = rustMin(f + g * env[last], maxVal);
    } else {
      for (int i = 0; i < l; ++i) noiseUv[static_cast<size_t>(i)] *= f + g * env[static_cast<size_t>(i)];
      ng.envLast = f + g * env[last];
    }
  }

  if (ng.prevVoiced || voiced) filtMa2(noiseV2.data(), l, kCoefMaV, ng.outStateV, noise.data());
  else std::fill_n(noise.begin(), l, 0.0f);
  if (ng.sinceUnvoiced < 2 || !voiced) addNoiseUv(ng, noiseUv.data(), l, lsf, nrgRatio, noise.data());
  else ng.outStateUv = {};
  ng.prevVoiced = voiced;
  ng.sinceUnvoiced = voiced ? ng.sinceUnvoiced + 1 : 0;
}

const FcbGains& fcbGains() noexcept {
  static const FcbGains g = [] {
    FcbGains t;
    for (size_t ix = 0; ix < t.uv.size(); ++ix)
      t.uv[ix] = m::powf(10.0f, 0.05f * (static_cast<float>(ix) * 1.0f + -90.0f));
    for (size_t ix = 0; ix < t.v.size(); ++ix)
      t.v[ix] = m::powf(10.0f, 0.05f * (static_cast<float>(ix) * 3.0f + -100.0f));
    return t;
  }();
  return g;
}

// ---- smpl_celpdec.rs ----

namespace {

constexpr int kLagSubfrLen = 40, kLtpInterpolDelay = 8, kAcbgM = 2;
constexpr float kPitchSharpeningCoef = 0.9881f;
constexpr float kDecAcbHighBoost[2] = {0.35f, 0.18f};
constexpr float kLsfInterpol4[2][4] = {{0.55f, 0.88f, 1.0f, 1.0f}, {0.3f, 0.65f, 0.95f, 1.0f}};
constexpr float kInterpolKernel[2 * kLtpInterpolDelay] = {
    -6.3925986e-6f, 0.00011064114f, -0.0009153038f,  0.00484772f,  -0.018698348f, 0.05759091f,
    -0.15997477f,   0.6170455f,     0.61704546f,     -0.15997475f, 0.057590906f,  -0.018698348f,
    0.00484772f,    -0.0009153038f, 0.000110641144f, -6.392598e-6f};

float dot(const float* a, const float* b, int l) {
  float r = 0.0f;
  for (int i = 0; i < l; ++i) r += a[i] * b[i];
  return r;
}

// Per-subframe LSF interpolation between prevLsf and lsf, then NLSF -> A.
void lpcInterpol(const Nlsf& lsf, Nlsf& prevLsf, const float* interpol, std::array<Lpc, kNumSubfr>& aOut,
                 std::array<Nlsf, kNumSubfr>& lsfsOut) {
  if (prevLsf[kLpcOrder - 1] == 0.0f) prevLsf = lsf;
  Nlsf ilsf{};
  float prevFactor = -1.0f;
  for (size_t j = 0; j < kNumSubfr; ++j) {
    if (interpol[j] == prevFactor) {
      aOut[j] = aOut[j - 1];
    } else {
      if (interpol[j] == 1.0f) ilsf = lsf;
      else
        for (size_t k = 0; k < kLpcOrder; ++k) ilsf[k] = prevLsf[k] * (1.0f - interpol[j]) + lsf[k] * interpol[j];
      aOut[j] = nlsf2a(ilsf);
    }
    prevFactor = interpol[j];
    lsfsOut[j] = ilsf;
  }
  prevLsf = ilsf;
}

void acbSynthesize(int len, const float* basis, std::array<float, kAcbgM> g, float highBoost, float* acb) {
  if (highBoost != 0.0f) {
    const float f0 = g[0] + 2.0f * g[1];
    float f1 = g[0] - g[1];
    const float absF2new = rustMin(std::fabs(f1) + highBoost, std::fabs(f0));
    f1 = f1 * (absF2new / (std::fabs(f1) + 1e-12f));
    g[0] = (f0 + 2.0f * f1) / 3.0f;
    g[1] = (f0 - f1) / 3.0f;
  }
  for (int i = 0; i < len; ++i) acb[i] = g[0] * basis[i];
  for (int i = 0; i < len; ++i) acb[i] += g[1] * basis[len + i];
}

// The ACB basis from the excitation history; advances state. state's logical start is
// stateLen - nLags * 40.
void synLtpBasis(const float* lags, int nLags, float* state, int stateLen, float* basis) {
  int p = stateLen - nLags * kLagSubfrLen;
  for (int sf = 0; sf < nLags; ++sf, p += kLagSubfrLen) {
    const int iLag = rustCastI32(std::floor(lags[sf]));
    const int b1 = (nLags + sf) * kLagSubfrLen;
    if (static_cast<float>(iLag) == lags[sf]) {
      for (int i = 0; i < kLagSubfrLen; ++i) state[p + i] = state[p + i - iLag];
      for (int i = 0; i < kLagSubfrLen; ++i) basis[sf * kLagSubfrLen + i] = state[p + i];
      for (int i = 0; i < kLagSubfrLen; ++i) basis[b1 + i] = state[p + i - iLag - 1] + state[p + i - iLag + 1];
      continue;
    }
    const float first = dot(state + (p - 1 - iLag - kLtpInterpolDelay), kInterpolKernel, 2 * kLtpInterpolDelay);
    const int srcBase = p - iLag - kLtpInterpolDelay;
    for (int nn = 0; nn < kLagSubfrLen; ++nn) {
      float ret = 0.0f;
      for (int i = 0; i < 8; ++i) ret += (state[srcBase + nn + i] + state[srcBase + nn + 15 - i]) * kInterpolKernel[i];
      state[p + nn] = ret;
    }
    // The index runs -1 -> 0 -> +40, so the last tap base is p + (40 - iLag - delay).
    const float last =
        dot(state + (p + kLagSubfrLen - iLag - kLtpInterpolDelay), kInterpolKernel, 2 * kLtpInterpolDelay);
    for (int i = 0; i < kLagSubfrLen; ++i) basis[sf * kLagSubfrLen + i] = state[p + i];
    basis[b1] = first + state[p + 1];
    for (int i = 0; i < kLagSubfrLen - 2; ++i) basis[b1 + 1 + i] = state[p + i] + state[p + i + 2];
    basis[b1 + kLagSubfrLen - 1] = state[p + kLagSubfrLen - 2] + last;
  }
}

// Voiced: add the ACB contribution into lpcRes; then push the subframe into the ACB state.
void celpDecode(float* acbState, int stateLen, bool voiced, int acbGainIdx, const float* lags, int numLags, int len,
                bool lowRate, float normalizedBitrate, float* lpcRes) {
  if (voiced) {
    const float highBoost = kDecAcbHighBoost[0] + (kDecAcbHighBoost[1] - kDecAcbHighBoost[0]) * normalizedBitrate;
    const int iLag = rustCastI32(lags[numLags - 1]);
    if (lowRate)
      for (int i = iLag; iLag >= 0 && i < len; ++i) lpcRes[i] += lpcRes[i - iLag] * kPitchSharpeningCoef;
    std::array<float, kSubfrLen * kAcbgM> basis{};
    std::array<float, kSubfrLen> acb{};
    synLtpBasis(lags, numLags, acbState, stateLen, basis.data());
    const tables::Cc& cc = tables::cc();
    const int16_t* cb = lowRate ? cc.acbgainsCbLrQ14 : cc.acbgainsCbHrQ14;
    const float sc = 1.0f / static_cast<float>(1 << 14);
    std::array<float, kAcbgM> gain{};
    if (acbGainIdx >= 0 && acbGainIdx < 16)
      for (int k = 0; k < kAcbgM; ++k)
        gain[static_cast<size_t>(k)] = static_cast<float>(cb[acbGainIdx * kAcbgM + k]) * sc;
    acbSynthesize(len, basis.data(), gain, highBoost, acb.data());
    for (int i = 0; i < len; ++i) lpcRes[i] += acb[static_cast<size_t>(i)];
  }
  std::copy(acbState + len, acbState + stateLen - len, acbState);
  std::copy_n(lpcRes, len, acbState + stateLen - 2 * len);
}

// AR(16) over one subframe; ybuf holds 16 samples of history before base.
void filtAr16(const float* x, const Lpc& a, float* ybuf, int base, int n) {
  for (int nn = 0; nn < n; ++nn) {
    float res = x[nn];
    for (int i = 0; i < kLpcOrder; ++i) res -= a[static_cast<size_t>(kLpcOrder - i)] * ybuf[base + nn - kLpcOrder + i];
    ybuf[base + nn] = res;
  }
}

}  // namespace

void CelpDecState::synthFrame(const Nlsf& nlsf, int lsfInterpolIdx, std::span<const int32_t, kIntfLen> pulses,
                              const CelpDecParams& params, bool lowRate, int frameLength16,
                              std::span<float, kIntfLen> out) noexcept {
  const FcbGains& gains = fcbGains();
  std::array<Lpc, kNumSubfr> a{};
  std::array<Nlsf, kNumSubfr> lsfs{};
  lpcInterpol(nlsf, lsfPrev_, kLsfInterpol4[std::clamp(lsfInterpolIdx, 0, 1)], a, lsfs);
  const float nbr = normalizedBitrate(params.totalPulses, frameLength16);

  // Sparse FCB pulses times the per-subframe FCB gain.
  std::array<float, kIntfLen> lpcRes{};
  const std::span<const float> gainTab = params.voiced ? std::span<const float>(gains.v) : gains.uv;
  for (size_t pos = 0; pos < kIntfLen; ++pos) {
    if (pulses[pos] == 0) continue;
    const int idx = params.fcbgIdx[pos / kSubfrLen];
    const float g = idx >= 0 && static_cast<size_t>(idx) < gainTab.size() ? gainTab[static_cast<size_t>(idx)] : 0.0f;
    lpcRes[pos] = static_cast<float>(pulses[pos]) * g;
  }

  std::array<float, kLpcOrder + kIntfLen> ybuf{};
  std::copy(lpcSynthMem_.begin(), lpcSynthMem_.end(), ybuf.begin());
  for (int sf = 0; sf < kNumSubfr; ++sf) {
    const auto s = static_cast<size_t>(sf);
    const int base = sf * kSubfrLen;
    const float sfLags[2] = {params.blockLags[2 * s], params.blockLags[2 * s + 1]};
    celpDecode(acbState_.data(), kAcbStateLen, params.voiced, params.acbgIdx[s], sfLags, 2, kSubfrLen, lowRate, nbr,
               lpcRes.data() + base);
    std::copy_n(lpcRes.begin() + base, kSubfrLen, excPre_.begin() + base);

    const float nrgres = decodeResNrg(params.nrgresDbqQ14[s], kSubfrLen);
    if (!params.voiced) prevNrgres_ = nrgres;
    std::array<float, kNoiseMaxSfLen> noise{};
    genNoise(noise_, std::span(lpcRes).subspan(static_cast<size_t>(base), kSubfrLen), kSubfrLen, params.voiced,
             params.sfPulses[s], nrgres, params.fcbgIdx[s], lsfs[s], nbr, gains.uv, noise);
    for (int i = 0; i < kSubfrLen; ++i) lpcRes[static_cast<size_t>(base + i)] += noise[static_cast<size_t>(i)];
    filtAr16(lpcRes.data() + base, a[s], ybuf.data(), kLpcOrder + base, kSubfrLen);
  }
  std::copy(ybuf.begin() + kLpcOrder, ybuf.end(), out.begin());
  std::copy(ybuf.end() - kLpcOrder, ybuf.end(), lpcSynthMem_.begin());

  // The HP comb keys on the energy-weighted mean of the 8 block lags (0: unvoiced).
  float lag = 0.0f;
  if (params.voiced) {
    float sl = 0.0f, sll = 0.0f;
    for (const float l : params.blockLags) {
      sl += l;
      sll += l * l;
    }
    lag = sl > 0.0f ? sll / sl : 0.0f;
  }
  std::array<float, kIntfLen> hpOut{};
  hpPostfilter(hp_, out, lag, hpOut);
  std::copy(hpOut.begin(), hpOut.end(), out.begin());
}

}  // namespace wa::voip::mlow
