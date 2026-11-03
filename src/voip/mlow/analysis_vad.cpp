// Ports of whatsapp-rust wacore/src/voip/mlow/{smpl_vad,smpl_signal_mode}.rs @ 0d1373a8
// (João Lucas de Oliveira Lopes, MIT).
#include "voip/mlow/analysis_vad.h"

#include <algorithm>
#include <bit>
#include <cmath>

#include "utils/wrapping.h"
#include "voip/mlow/common.h"
#include "voip/mlow/math.h"

namespace wa::voip::mlow {
namespace {

// ---- SILK fixed point ----

constexpr int32_t kInt32Max = 0x7FFFFFFF, kInt16Max = 0x7FFF, kInt16Min = -0x8000;

int32_t sat16(int32_t a) { return std::clamp(a, kInt16Min, kInt16Max); }
int32_t smulwb(int32_t a, int32_t b) {
  return static_cast<int32_t>((static_cast<int64_t>(a) * static_cast<int16_t>(b)) >> 16);
}
int32_t smlawb(int32_t a, int32_t b, int32_t c) {
  return static_cast<int32_t>(a + ((static_cast<int64_t>(b) * static_cast<int16_t>(c)) >> 16));
}
int32_t smulww(int32_t a, int32_t b) { return static_cast<int32_t>((static_cast<int64_t>(a) * b) >> 16); }
int32_t smulbb(int32_t a, int32_t b) { return static_cast<int16_t>(a) * static_cast<int16_t>(b); }
int32_t smlabb(int32_t a, int32_t b, int32_t c) {
  return static_cast<int32_t>(utils::wrappingAdd(static_cast<uint32_t>(a), static_cast<uint32_t>(smulbb(b, c))));
}
int32_t addPosSat32(int32_t a, int32_t b) {
  const uint32_t s = utils::wrappingAdd(static_cast<uint32_t>(a), static_cast<uint32_t>(b));
  return (s & 0x80000000u) != 0 ? kInt32Max : static_cast<int32_t>(s);
}
int32_t clz32(int32_t x) { return std::countl_zero(static_cast<uint32_t>(x)); }
void clzFrac(int32_t in, int32_t& lz, int32_t& fracQ7) {
  lz = clz32(in);
  const auto x = static_cast<uint32_t>(in);
  const int r = (24 - lz) & 31;  // rotate right; std::rotr negates an unsigned inside
  fracQ7 = static_cast<int32_t>(x >> r | x << ((32 - r) & 31)) & 0x7f;
}
int32_t lin2log(int32_t in) {
  int32_t lz = 0, frac = 0;
  clzFrac(in, lz, frac);
  return smlawb(frac, frac * (128 - frac), 179) + ((31 - lz) << 7);
}
int32_t sqrtApprox(int32_t x) {
  if (x <= 0) return 0;
  int32_t lz = 0, frac = 0;
  clzFrac(x, lz, frac);
  int32_t y = (lz & 1) != 0 ? 32768 : 46214;
  y >>= lz >> 1;
  return smlawb(y, y, smulbb(213, frac));
}
int32_t sigmQ15(int32_t in) {
  constexpr int32_t kSlope[6] = {237, 153, 73, 30, 12, 7};
  constexpr int32_t kPos[6] = {16384, 23955, 28861, 31213, 32178, 32548};
  constexpr int32_t kNeg[6] = {16384, 8812, 3906, 1554, 589, 219};
  if (in < 0) {
    in = -in;
    return in >= 6 * 32 ? 0 : kNeg[in >> 5] - smulbb(kSlope[in >> 5], in & 0x1F);
  }
  return in >= 6 * 32 ? 32767 : kPos[in >> 5] + smulbb(kSlope[in >> 5], in & 0x1F);
}
int32_t rshiftRound(int32_t a, int shift) { return shift == 1 ? (a >> 1) + (a & 1) : ((a >> (shift - 1)) + 1) >> 1; }

constexpr int kBands = 4, kSubfrLog2 = 2, kSubfrs = 1 << kSubfrLog2;
constexpr int32_t kNoiseLevelSmoothCoefQ16 = 1024, kNoiseLevelsBias = 50, kNegativeOffsetQ5 = 128;
constexpr int32_t kSnrFactorQ16 = 45000;
constexpr int32_t kTiltWeights[kBands] = {30000, 6000, -12000, -12000};
constexpr int32_t kAFb120 = 3894 << 1, kAFb121 = -29322;
constexpr int32_t kDtxThresQ8 = 12;  // SILK_FIX_CONST(0.05, 8)

// A 2-band split by first-order allpasses: low band to outL[k], high band to outH[k]. In place
// (in == outL) is safe: in[2k], in[2k+1] are read before out[k] is written.
void anaFiltBank1(const int32_t* in, std::array<int32_t, 2>& s, int32_t* outL, int32_t* outH, int n) {
  for (int k = 0; k < n >> 1; ++k) {
    int32_t in32 = in[2 * k] << 10;
    int32_t y = in32 - s[0];
    int32_t x = smlawb(y, y, kAFb121);
    const int32_t out1 = s[0] + x;
    s[0] = in32 + x;
    in32 = in[2 * k + 1] << 10;
    y = in32 - s[1];
    x = smulwb(y, kAFb120);
    const int32_t out2 = s[1] + x;
    s[1] = in32 + x;
    outH[k] = sat16(rshiftRound(out2 - out1, 11));
    outL[k] = sat16(rshiftRound(out2 + out1, 11));
  }
}

}  // namespace

VadState::VadState() noexcept {
  for (size_t b = 0; b < kBands; ++b) {
    noiseLevelBias_[b] = std::max(kNoiseLevelsBias / static_cast<int32_t>(b + 1), 1);
    nl_[b] = 100 * noiseLevelBias_[b];
    invNl_[b] = kInt32Max / nl_[b];
  }
}

void VadState::getNoiseLevels(const std::array<int32_t, 4>& px) {
  int32_t minCoef = 0;
  if (counter_ < 1000) {
    minCoef = kInt16Max / ((counter_ >> 4) + 1);
    ++counter_;
  }
  for (size_t b = 0; b < kBands; ++b) {
    const int32_t nl = nl_[b];
    const int32_t nrg = addPosSat32(px[b], noiseLevelBias_[b]);
    const int32_t invNrg = kInt32Max / nrg;
    int32_t coef = nrg > (nl << 3) ? kNoiseLevelSmoothCoefQ16 >> 3
                   : nrg < nl      ? kNoiseLevelSmoothCoefQ16
                                   : smulwb(smulww(invNrg, nl), kNoiseLevelSmoothCoefQ16 << 1);
    coef = (coef * (100 + noiseLvlUpdateSpeed_)) / 100;
    coef = std::max(coef, minCoef);
    invNl_[b] = smlawb(invNl_[b], invNrg - invNl_[b], coef);
    nl_[b] = std::min(kInt32Max / invNl_[b], 0x00FFFFFF);
  }
}

int32_t VadState::getSaQ8(const int32_t* in, int framelen) {
  const int fl1 = framelen >> 1, fl2 = framelen >> 2, fl3 = framelen >> 3;
  std::array<int, kBands> off{};
  off[1] = fl3 + fl2;
  off[2] = off[1] + fl3;
  off[3] = off[2] + fl2;
  std::array<int32_t, 400> x{};                                          // off[3] + framelen / 2, framelen <= 320
  anaFiltBank1(in, anaState_, x.data(), x.data() + off[3], framelen);    // 0-8 kHz -> 0-4 and 4-8
  anaFiltBank1(x.data(), anaState1_, x.data(), x.data() + off[2], fl1);  // 0-4 -> 0-2 and 2-4
  anaFiltBank1(x.data(), anaState2_, x.data(), x.data() + off[1], fl2);  // 0-2 -> 0-1 and 1-2

  // HP on the lowest band, -3 dB @ 66 Hz.
  const int32_t aNegQ16 = (53084 * (100 - highpassSharpness_)) / 100;
  const int32_t bQ16 = (65536 + aNegQ16) / 2;
  for (int i = 0; i < fl3; ++i) {
    const int32_t inval = smulwb(bQ16, x[static_cast<size_t>(i)]);
    const int32_t outval = sat16(hpState_ - inval);
    hpState_ = smlawb(inval, aNegQ16, outval);
    x[static_cast<size_t>(i)] = outval;
  }

  std::array<int32_t, kBands> xnrg{};
  for (size_t b = 0; b < kBands; ++b) {
    const int dec = framelen >> std::min(kBands - static_cast<int>(b), kBands - 1);
    const int decSubfrLen = dec >> kSubfrLog2;
    int decSubfrOffset = 0;
    xnrg[b] = xnrgSubfr_[b];
    int32_t sumSquared = 0;
    for (int s = 0; s < kSubfrs; ++s) {
      sumSquared = 0;
      for (int i = 0; i < decSubfrLen; ++i) {
        const int32_t t = x[static_cast<size_t>(off[b] + i + decSubfrOffset)] >> 3;
        sumSquared = smlabb(sumSquared, t, t);
      }
      xnrg[b] = addPosSat32(xnrg[b], s < kSubfrs - 1 ? sumSquared : sumSquared >> 1);
      decSubfrOffset += decSubfrLen;
    }
    xnrgSubfr_[b] = sumSquared;
  }
  getNoiseLevels(xnrg);

  int32_t sumSquared = 0;
  for (size_t b = 0; b < kBands; ++b) {
    const int32_t speechNrg = xnrg[b] - nl_[b];
    if (speechNrg <= 0) continue;
    const int32_t ratioQ8 = (static_cast<uint32_t>(xnrg[b]) & 0xFF800000u) == 0 ? (xnrg[b] << 8) / (nl_[b] + 1)
                                                                                : xnrg[b] / ((nl_[b] >> 8) + 1);
    const int32_t snrQ7 = lin2log(ratioQ8) - 8 * 128;
    sumSquared = smlabb(sumSquared, snrQ7, snrQ7);
    // (the tilt measure the reference also computes here is unused)
  }
  sumSquared /= kBands;
  const int32_t pSnrDbQ7 = static_cast<int16_t>(3 * sqrtApprox(sumSquared));
  const int32_t snrFactorQ16 = (kSnrFactorQ16 * (150 - nonBinariness_)) / 150;
  const int32_t saQ15 = sigmQ15(smulwb(snrFactorQ16, pSnrDbQ7) - kNegativeOffsetQ5);
  return std::min(saQ15 >> 7, 0xFF);
}

VadState::PacketResult VadState::processPacket(std::span<const int16_t> pcm, int framelen) noexcept {
  constexpr int kFrames = 3, kPacketMs = 60;
  PacketResult r;
  framelen = std::clamp(framelen, 8, 320);
  if (pcm.size() < static_cast<size_t>(kFrames * framelen)) return r;
  enum class Type { Active, Inactive, Hangover };
  std::array<Type, kFrames> type{};
  for (int i = 0; i < kFrames; ++i) {
    std::array<int32_t, 320> frame{};
    for (int k = 0; k < framelen; ++k) frame[static_cast<size_t>(k)] = pcm[static_cast<size_t>(i * framelen + k)];
    const int32_t sa = getSaQ8(frame.data(), framelen);
    r.vadResults[static_cast<size_t>(i)] = static_cast<float>(sa) / 256.0f;
    type[static_cast<size_t>(i)] = sa > kDtxThresQ8 ? Type::Active : Type::Inactive;
  }
  for (Type& t : type) {
    if (t == Type::Active) {
      remainingDtxHangover_ = hangoverMs_;
      r.speechDetected = true;
    } else if (remainingDtxHangover_ > 0) {
      t = Type::Hangover;
      remainingDtxHangover_ -= kPacketMs / kFrames;
    }
    if (t != Type::Inactive) r.codedAsActiveVoice = true;
  }
  return r;
}

// ---- smpl_signal_mode.rs ----

namespace {

constexpr float kVuvWeights[5] = {1.0f, 0.5f, 0.5f, 0.7f, 0.3f};
constexpr float kVuvHyst = 0.05f;
constexpr size_t kTransitionIx = kFLen / 3;
constexpr float kHarmonicityUndef = -10000.0f;
constexpr int kNumHarms = 4;

float sigmoid(float x) {
  if (x > 80.0f) return 1.0f;
  if (x < -80.0f) return 0.0f;
  return 1.0f / (1.0f + m::expf(-x));
}

float recomputeHarmonicity(float harmHz, float invF2StepHz, const PowerSpectrum& f2w) {
  const float harmWidth = harmHz * invF2StepHz;
  if (!(harmWidth > 1.97f)) return 0.1f;
  std::array<float, 2 * kNumHarms + 1> pv{};
  for (size_t h = 0; h < pv.size(); ++h) {
    const float ixStart = 0.5f * static_cast<float>(h) * harmWidth;
    const float ixEnd = ixStart + harmWidth;
    const int idxStart = rustCastI32(std::ceil(ixStart)), idxEnd = rustCastI32(std::floor(ixEnd));
    const auto weightsLen = static_cast<size_t>(std::max(idxEnd - idxStart + 1, 0));
    std::array<float, 20> w{};
    const float invHarmWidth = 1.0f / harmWidth;
    for (size_t i = 0; i < std::min(weightsLen, w.size()); ++i) {
      float t = (static_cast<float>(idxStart) - ixStart + static_cast<float>(i)) * invHarmWidth;
      t -= t * t;
      w[i] = t * t;
    }
    // The reference assumes the window stays within F2w; clamp so a short lag cannot read past it.
    const size_t base = std::min(static_cast<size_t>(std::max(idxStart, 0)), f2w.size());
    const size_t avail = std::min(f2w.size() - base, weightsLen);
    float dot = 0.0f, sum = 0.0f;
    for (size_t i = 0; i < std::min(avail, w.size()); ++i) dot += f2w[base + i] * w[i];
    for (size_t i = 0; i < std::min(weightsLen, w.size()); ++i) sum += w[i];
    pv[h] = std::sqrt(dot / sum + 1e-30f);
  }
  constexpr float kPeakW[3] = {1.0f, 10.0f, 1.0f}, kValleyW[3] = {5.0f, 2.0f, 5.0f};
  std::array<float, kNumHarms> ratiosLog{}, weights{};
  for (size_t h = 0; h < kNumHarms; ++h) {
    const float peak = kPeakW[0] * pv[2 * h] + kPeakW[1] * pv[2 * h + 1] + kPeakW[2] * pv[2 * h + 2];
    const float valley = kValleyW[0] * pv[2 * h] + kValleyW[1] * pv[2 * h + 1] + kValleyW[2] * pv[2 * h + 2];
    ratiosLog[h] = m::logf(peak / valley);
    weights[h] = std::sqrt(peak + valley + 1e-30f);
  }
  float dot = 0.0f, sum = 0.0f;
  for (size_t h = 0; h < kNumHarms; ++h) dot += weights[h] * ratiosLog[h];
  for (size_t h = 0; h < kNumHarms; ++h) sum += weights[h];
  return dot / sum;
}

}  // namespace

PowerSpectrum buildF2w(const PowerSpectrum& f2) noexcept {
  PowerSpectrum f2w{};
  for (size_t i = 2; i < f2w.size(); ++i) f2w[i] = f2[i] * static_cast<float>(i + 3);
  return f2w;
}

// With a fresh cache the cached path is a plain recompute (the 50-entry cache is consulted only
// within one call, and harm_ix past it recomputes too).
float harmStrengthAt(float avgLag, const PowerSpectrum& f2w) noexcept {
  const float invF2StepHz = 2.0f * static_cast<float>(kFLen - 1) / 16000.0f;
  return recomputeHarmonicity(16000.0f / avgLag, invF2StepHz, f2w);
}

float getSignalMode(float pitchcorr, std::span<const float> lags, float avgLag, float harmStrength,
                    const PowerSpectrum& f2, float spActProb, VuvMode& vuv, float bias) noexcept {
  const float corrStrength = -m::logf((1.0f / (0.1f + 0.75f * std::clamp(pitchcorr, 0.0f, 1.0f))) - 1.0f);
  const float vadStrength = 0.04f * (1.0f - 1.04f / (spActProb + 0.04f));
  float nrgLo = 0.0f, nrgHi = 0.0f;
  for (size_t i = 2; i < kTransitionIx; ++i)
    nrgLo += f2[i] * static_cast<float>(i + 3) * static_cast<float>(kTransitionIx - i);
  for (size_t i = kTransitionIx; i < kFLen; ++i)
    nrgHi += f2[i] * static_cast<float>(i + 3) * static_cast<float>(i - kTransitionIx);
  if (vadStrength < -0.1f) {
    const float smth = -0.5f * vadStrength;
    vuv.nrgLoBgn += smth * (nrgLo - vuv.nrgLoBgn);
    vuv.nrgHiBgn += smth * (nrgHi - vuv.nrgHiBgn);
  }
  const float tiltLin =
      (rustMax(nrgLo - vuv.nrgLoBgn, 0.0f) - rustMax(nrgHi - vuv.nrgHiBgn, 0.0f)) / (nrgLo + nrgHi + 1e-9f);
  const float tiltStrength = tiltLin * tiltLin * tiltLin;
  const float lagStrength = -sigmoid(0.25f * (38.0f - avgLag));
  float wsum = 0.0f;
  for (const float w : kVuvWeights) wsum += w;
  float vs = (kVuvWeights[0] * corrStrength + kVuvWeights[1] * vadStrength + kVuvWeights[2] * tiltStrength +
              kVuvWeights[3] * harmStrength + kVuvWeights[4] * lagStrength) /
                 wsum +
             bias;
  if (vuv.lastLagPrev > 0.0f) {
    float t = m::log2f(lags[0] / vuv.lastLagPrev);
    if (t > 0.0f) t *= 0.5f;
    vuv.voicingPrev /= 0.4f + t * t;
  }
  vs += vuv.voicingPrev * kVuvHyst;
  vuv.voicingPrev = m::tanhf(3.0f * vs);
  vuv.lastLagPrev = lags.back();
  return vs;
}

}  // namespace wa::voip::mlow
