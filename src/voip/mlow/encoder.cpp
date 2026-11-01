// Ports of whatsapp-rust wacore/src/voip/mlow/{analysis,encode,params}.rs @ 0d1373a8
// (João Lucas de Oliveira Lopes, MIT).
// Dropped as dead in the Rust analysis (nothing reads them): the per-frame shadow synthesis and the
// analysis-side LSF predictor mirror. The output does not depend on either.
#include "voip/mlow/encoder.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <tuple>

#include "utils/wrapping.h"
#include "voip/mlow/analysis_lpc.h"
#include "voip/mlow/common.h"
#include "voip/mlow/lsf_quant.h"
#include "voip/mlow/params_codec.h"
#include "voip/mlow/postfilter.h"
#include "voip/mlow/range_coder.h"
#include "voip/mlow/synthesis.h"
#include "voip/mlow/tables.h"

namespace wa::voip::mlow {

// ---- params.rs ----

struct RawSym {
  uint32_t sym = 0, nbits = 0;
};
struct PulseParams {
  int total = 0;
  std::array<int, 4> subfr{};
  std::array<int, 4 * kMaxPulsesPerSf> magRuns{};  // run-length symbols in read order
  int numMagRuns = 0;
  std::array<RawSym, 4 * kMaxPulsesPerSf / 15 + 4> signSyms{};
  int numSignSyms = 0;
};
struct InternalParams {
  LsfIndices lsf;
  PulseParams pulses;
  std::array<int, 4> pitchGainIdx{}, pitchFiltIdx{};
  int blocksegIdx = 0;
  std::array<int, kPitchSubframes> laginds{};
  int gainMain = 0, gainDelta = 0;
  std::array<int, 4> nrgRes{};
};
struct Encoder::Analysis {
  uint8_t toc = 0;
  bool codedAsActiveVoice = false;
  std::array<InternalParams, 3> internal{};
};

namespace {

constexpr int kOrder = kLpcOrder, kIntf = kIntfLen, kSubfr = kSubfrLen;
constexpr int kLpcHistLen = 144, kLpcPre = 96, kLsfSurv = 6, kWinnextWbLen = 32;
constexpr float kLsfRdwAdj = 1.1952286f;  // sqrt(20000 / 14000)
constexpr int kMainBitRate = 20000, kComplexity = 8;
constexpr int kCelpPercRespLen = 32, kCelpFcbSubfrLen = 80, kCelpSubfrPerPacket = 12;
constexpr int kPercRLen = kCelpPercRespLen + 1;
constexpr int kFcbTotSurv20msMax = 100;
constexpr float kEncHpFcornerHz = 35.0f;
constexpr float kPercEmphPitch = -0.82f;
constexpr int kPitchPercRespLen = 17, kPitchLagMax = 320, kPitchLookahead = 7;
constexpr int kNeed = kFrameSamples;

using Pred = std::array<float, 17>;
using PercCorrs = std::array<std::array<float, kPercRLen>, kNumSubfr>;
using Wght = std::array<std::array<float, kCelpPercRespLen>, kNumSubfr>;

Wght percCorrsToWght(const PercCorrs& corrs, float emph, int respLen) {
  Wght w{};
  for (size_t sf = 0; sf < kNumSubfr; ++sf)
    percAc2a(corrs[sf], emph, respLen, kPercReg, std::span(w[sf]).first(static_cast<size_t>(respLen)));
  return w;
}

// One subframe's residual under its predcoef; win carries 16 samples of history.
void residualSubfr(const Pred& a, const float* win, int sf, float* out) {
  for (int n = 0; n < kSubfr; ++n) {
    const int idx = kOrder + sf * kSubfr + n;
    float acc = win[idx];
    for (int j = 1; j <= kOrder; ++j) acc += a[static_cast<size_t>(j)] * win[idx - j];
    out[n] = acc;
  }
}

std::array<Pred, kNumSubfr> toPred(const std::array<Lpc, kNumSubfr>& lpc) {
  std::array<Pred, kNumSubfr> p{};
  for (size_t sf = 0; sf < kNumSubfr; ++sf) std::copy(lpc[sf].begin(), lpc[sf].end(), p[sf].begin());
  return p;
}

PulseParams buildPulseParams(const std::array<int32_t, kIntf>& pulse) {
  PulseParams pp;
  constexpr int posPer = kIntf / 4;
  for (int sf = 0; sf < 4; ++sf) {
    int s = 0;
    for (int n = sf * posPer; n < (sf + 1) * posPer; ++n) s += std::abs(pulse[static_cast<size_t>(n)]);
    pp.subfr[static_cast<size_t>(sf)] = s;
  }
  pp.total = pp.subfr[0] + pp.subfr[1] + pp.subfr[2] + pp.subfr[3];
  std::array<int, 4 * kMaxPulsesPerSf> signs{};
  int numSigns = 0;
  for (int sf = 0; sf < 4; ++sf) {
    if (pp.subfr[static_cast<size_t>(sf)] <= 0) continue;
    const int base = posPer * sf;
    int runPos = base;
    bool first = true;
    for (int p = base; p < base + posPer; ++p) {
      const int v = pulse[static_cast<size_t>(p)];
      if (v == 0) continue;
      const int mag = std::abs(v);
      if (pp.numMagRuns >= static_cast<int>(pp.magRuns.size())) break;
      pp.magRuns[static_cast<size_t>(pp.numMagRuns++)] = first ? p - base : p - runPos;
      runPos = p;
      for (int k = 1; k < mag && pp.numMagRuns < static_cast<int>(pp.magRuns.size()); ++k)
        pp.magRuns[static_cast<size_t>(pp.numMagRuns++)] = 0;
      if (numSigns < static_cast<int>(signs.size())) signs[static_cast<size_t>(numSigns++)] = v < 0 ? -1 : 1;
      first = false;
    }
  }
  // Signs in raw symbols of up to 15 bits, MSB first.
  for (int p = 0; p < numSigns;) {
    const int nbits = std::min(numSigns - p, 15);
    uint32_t sym = 0;
    for (int q = 0; q < nbits; ++q)
      if (signs[static_cast<size_t>(p + q)] > 0) sym |= 1u << (nbits - 1 - q);
    pp.signSyms[static_cast<size_t>(pp.numSignSyms++)] = {sym, static_cast<uint32_t>(nbits)};
    p += nbits;
  }
  return pp;
}

// The (gain main, gain delta) whose linear gain is closest to target (the silent frame's).
std::pair<int, int> rateControlGains(double target) {
  const tables::Cc& cc = tables::cc();
  const auto reconAt = [&](uint32_t addr) {
    const uint32_t off = utils::wrappingSub(addr, cc.gainReconBase);
    return off / 2 < tables::kGainReconLen && off % 2 == 0 ? cc.gainRecon[off / 2] : 0;
  };
  const int cb1 = reconAt(utils::wrappingAdd(cc.gainReconBase, 4u));
  double best = std::numeric_limits<double>::infinity();
  std::pair<int, int> out{0, 0};
  for (int gm = 0; gm < 84; ++gm) {
    const int base7 = gm * cb1 - 0x154000;
    for (int gd = 0; gd < 98; ++gd) {
      const int gq = base7 + (reconAt(0xf35f0u + static_cast<uint32_t>(4 * gd) * 2) << 4);
      const double d = std::fabs(gainLin(gq) - target);
      if (d < best) best = d, out = {gm, gd};
    }
  }
  return out;
}

}  // namespace

Encoder::Encoder() noexcept : celp_(false, kCelpPercRespLen, kCelpFcbSubfrLen, kCelpSubfrPerPacket) {
  hpCoefs(kEncHpFcornerHz, hpMa_, hpAr_);
}

void Encoder::reset() noexcept { *this = Encoder(); }

Result<size_t> Encoder::encode(std::span<const float> pcm, std::span<uint8_t> out) noexcept {
  if (pcm.size() != kFrameSamples) return std::unexpected(Error::FrameLength);
  for (size_t i = 0; i < pcm.size(); ++i) clean_[i] = std::isnan(pcm[i]) ? 0.0f : std::clamp(pcm[i], -1.0f, 1.0f);
  for (size_t i = 0; i < clean_.size(); ++i)
    vadPcm_[i] = static_cast<int16_t>(rustCastI32(std::clamp(std::round(clean_[i] * 32768.0f), -32768.0f, 32767.0f)));
  return encodeClean(vadPcm_, out);
}

Result<size_t> Encoder::encode(std::span<const int16_t> pcm, std::span<uint8_t> out) noexcept {
  if (pcm.size() != kFrameSamples) return std::unexpected(Error::FrameLength);
  for (size_t i = 0; i < pcm.size(); ++i) clean_[i] = static_cast<float>(pcm[i]) / 32768.0f;
  return encodeClean(pcm, out);
}

// ---- analysis.rs ----

namespace {

// What one internal frame's analysis threads through its steps.
struct FrameCtx {
  int intf = 0;
  float spActProb = 0;
  bool codedAsActiveVoice = false;
  PowerSpectrum f2{};
  float voicingStrength = 0;
  PercCorrs percCorrs{};
  std::array<std::array<float, 2>, kNumSubfr> blockLags{};
};

}  // namespace

void Encoder::analyze(std::span<const int16_t> vadPcm, Analysis& fp) noexcept {
  const VadState::PacketResult vad = vad_.processPacket(vadPcm, kIntf);

  // The encoder's 35 Hz input high-pass.
  std::array<float, kNeed> hp{};
  filtArma2(clean_, hpMa_, hpAr_, hpState_, hp);

  // int16-scaled with 16 samples of history; normalized with 16 + 32 (the excitation leads the
  // input by 32 samples, xhp_frame vs x_in16k); and the LPC window's [144 history | 960 | 32 zeros].
  std::array<double, kOrder + kNeed> x{};
  std::copy(hist_.end() - kOrder, hist_.end(), x.begin());
  for (int i = 0; i < kNeed; ++i)
    x[static_cast<size_t>(kOrder + i)] = static_cast<double>(hp[static_cast<size_t>(i)]) * 32768.0;
  constexpr int resLead = kOrder + kWinnextWbLen;
  std::array<float, resLead + kNeed> xn{};
  for (int i = 0; i < resLead; ++i)
    xn[static_cast<size_t>(i)] = static_cast<float>(hist_[static_cast<size_t>(i)] / 32768.0);
  std::copy(hp.begin(), hp.end(), xn.begin() + resLead);
  std::array<float, kLpcHistLen + kNeed + kWinnextWbLen> hpFull{};
  std::copy(lpcHist_.begin(), lpcHist_.end(), hpFull.begin());
  std::copy(hp.begin(), hp.end(), hpFull.begin() + kLpcHistLen);

  const auto sample = [&](int intf, int rel) -> float {  // xhp_frame-relative HP, into the last packet
    const int idx = intf * kIntf - kWinnextWbLen + rel;
    if (idx >= 0) return idx < kNeed ? hp[static_cast<size_t>(idx)] : 0.0f;
    const int k = idx + kPitchLagMax;
    return k >= 0 ? hpPitchHist_[static_cast<size_t>(k)] : 0.0f;
  };

  Nlsf prevNlsf{};
  bool havePrevNlsf = false;  // reset every packet, unlike prevLsfq_
  for (int f = 0; f < 3; ++f) {
    FrameCtx cs;
    cs.intf = f;
    cs.spActProb = vad.vadResults[static_cast<size_t>(f)];
    cs.codedAsActiveVoice = vad.codedAsActiveVoice;
    const double* win = x.data() + f * kIntf;   // 16 history samples then the frame
    const float* winN = xn.data() + f * kIntf;  // 48 history samples then the frame

    // LPC front end over the 448-sample buffer starting 96 before this frame.
    LpcBuf lpcbuf{};
    std::copy_n(hpFull.begin() + (kLpcHistLen - kLpcPre + f * kIntf), kLpcBufLen, lpcbuf.begin());
    Lpc a{};
    lpcAnalyze(windowLpc20(lpcbuf, f < 2), a, cs.f2);
    const Nlsf nlsf = a2nlsf16(a);

    // The shared perceptual autocorrelation: odd subframes over a pair window, even ones
    // interpolated with the previous pair (advances the perceptual model once per frame).
    for (int sf = 1; sf < kNumSubfr; sf += 2) {
      std::array<float, 2 * kSubfr + 32> xs{};
      const int start = f * kIntf + (sf - 1) * kSubfr;
      for (size_t i = 0; i < xs.size(); ++i) {
        const size_t idx = static_cast<size_t>(start) + i;
        xs[i] = idx < hp.size() ? hp[idx] : 0.0f;
      }
      std::array<float, kPercRLen> r{};
      percModel(perc_, xs, 20, f == 2 && sf == kNumSubfr - 1, r);
      auto& even = cs.percCorrs[static_cast<size_t>(sf - 1)];
      for (size_t i = 0; i < kPercRLen; ++i) even[i] = 0.5f * (r[i] + percPrev_[i]);
      percPrev_ = r;
      cs.percCorrs[static_cast<size_t>(sf)] = r;
    }

    // The perceptually weighted speech (ltp_buf): shift one frame left, write this frame and the
    // lookahead through the 17-tap pitch weighting.
    {
      const Wght resp = percCorrsToWght(cs.percCorrs, kPercEmphPitch, kPitchPercRespLen);
      constexpr int keep = kMaxLtpBufLen - kIntf - kPitchLookahead;
      std::copy(ltpBuf_.begin() + kIntf, ltpBuf_.begin() + kIntf + keep, ltpBuf_.begin());
      const auto weighted = [&](const std::array<float, kCelpPercRespLen>& coef, int pos) {
        float res = sample(f, pos);
        for (int j = 1; j < kPitchPercRespLen; ++j) res += coef[static_cast<size_t>(j)] * sample(f, pos - j);
        return res;
      };
      constexpr int wOrigin = kMaxLtpBufLen - kNumSubfr * kSubfr - kPitchLookahead;
      for (int i = 0; i < kNumSubfr; ++i)
        for (int n = 0; n < kSubfr; ++n)
          ltpBuf_[static_cast<size_t>(wOrigin + i * kSubfr + n)] =
              weighted(resp[static_cast<size_t>(i)], i * kSubfr + n);
      for (int n = 0; n < kPitchLookahead; ++n)
        ltpBuf_[static_cast<size_t>(kMaxLtpBufLen - kPitchLookahead + n)] = weighted(resp[kNumSubfr - 1], kIntf + n);
    }
    const PitchEstimate pr = estimatePitch(pitchEst_, ltpBuf_, cs.f2, cs.codedAsActiveVoice);
    const float vstr = getSignalMode(pr.pitchcorr, pr.lags, pr.avgLag, pr.harmStrength, cs.f2, cs.spActProb, vuv_);
    cs.voicingStrength = vstr;
    const bool voiced = vstr > 0.0f && cs.codedAsActiveVoice;
    if (!voiced) pitchEst_.resetCond();

    // The LSF quantizer (conditional on a same-class previous frame) and the decoder's rebuild.
    const auto quantize = [&](int v, int& grid, std::array<int, 16>& stage2) {
      const bool cond = prevVoiced_ == (v != 0) && f > 0;
      const LsfQuantResult q = cond ? lsfQuantCond(a, nlsf, prevLsfq_, v, 0, kLsfRdwAdj, kLsfSurv)
                                    : lsfQuant(a, nlsf, v, 0, kLsfRdwAdj, kLsfSurv);
      grid = q.qi[0];
      std::copy_n(q.qi.begin() + 1, 16, stage2.begin());
      return reconstructNlsf(v, 0, grid, stage2,
                             havePrevNlsf ? std::span<const float>(prevNlsf) : std::span<const float>());
    };
    // Per subframe: the bitrate controller, then the CELP encoder.
    const auto runCelp = [&](const std::array<Pred, kNumSubfr>& predcoefs, const std::array<float, kIntf>& resLpc,
                             const std::array<std::array<float, 2>, kNumSubfr>& blockLags, const float* emph, int v) {
      const Wght wght = percCorrsToWght(cs.percCorrs, emph[0], kCelpPercRespLen);
      std::array<float, kNumSubfr> wnrgs{};
      for (int sf = 0; sf < kNumSubfr; ++sf) {
        float e = 0.0f;
        for (int i = 0; i < kSubfr; ++i) {
          const float s = resLpc[static_cast<size_t>(sf * kSubfr + i)] * 32768.0f;
          e += s * s;
        }
        wnrgs[static_cast<size_t>(sf)] = e;
      }
      const BitrateControllerInputs enc{.mainBitRate = kMainBitRate, .complexity = kComplexity};
      std::array<CelpSubframeOut, kNumSubfr> outs{};
      for (int sf = 0; sf < kNumSubfr; ++sf) {
        const auto s = static_cast<size_t>(sf);
        const float wnrgNext = sf + 1 < kNumSubfr ? wnrgs[s + 1] : wnrgs[s];
        const auto ctl = bitrate_.control(enc, 0, cs.codedAsActiveVoice ? 1 : 0, cs.spActProb, v != 0 ? 0.0f : 2.0f,
                                          cs.voicingStrength, v, wnrgs[s], wnrgNext, 0, 320, 80);
        std::array<int16_t, kMaxPulsesPerSf> numsurv;
        numsurv.fill(1);
        constexpr int totSurv = 1000 * (kFcbTotSurv20msMax * kCelpFcbSubfrLen) / (20 * 16000);
        distributeFcbSurv(numsurv, ctl.maxPulsesPerSubfr[1], totSurv);
        const float lags[3] = {blockLags[s][0], blockLags[s][1], blockLags[s][1]};
        outs[s] = celp_.encodeSubframe(std::span(resLpc).subspan(s * kSubfr, kSubfr), predcoefs[s], wght[s], lags,
                                       ctl.subfrImportance, ctl.maxPulsesPerSubfr, numsurv);
      }
      return outs;
    };
    const auto mainPulses = [](const std::array<CelpSubframeOut, kNumSubfr>& outs) {
      std::array<int32_t, kIntf> pv{};
      for (size_t sf = 0; sf < kNumSubfr; ++sf) {
        const CelpSubframeOut& o = outs[sf];
        for (int k = 0; k < std::max<int>(o.nPulses[kCelpRateMain], 0); ++k) {
          const int v = o.pulses[kCelpRateMain][static_cast<size_t>(k)];
          const int sign = 1 + 2 * (v >> 15), pos = v * sign - 1;
          if (pos >= 0 && pos < kSubfr) pv[sf * kSubfr + static_cast<size_t>(pos)] += sign;
        }
      }
      return pv;
    };

    InternalParams& ip = fp.internal[static_cast<size_t>(f)];
    Nlsf committed{};
    bool isVoiced = false;
    if (voiced) {
      // The estimator's contour and per-block lags; the CELP ACB uses the decoder's lags.
      std::array<float, 8> blockLags8{};
      for (size_t b = 0; b < 8; ++b) blockLags8[b] = rustMin(static_cast<float>(pr.laginds[b]) * 0.5f + 32.0f, 320.0f);
      for (size_t sf = 0; sf < kNumSubfr; ++sf) cs.blockLags[sf] = {blockLags8[2 * sf], blockLags8[2 * sf + 1]};
      int grid = 0;
      std::array<int, 16> stage2{};
      const Nlsf brec = quantize(1, grid, stage2);
      Nlsf ilsf{};
      const auto predcoefs = toPred(lpcInterpol(brec, prevLsfq_, 0, ilsf));
      std::array<float, kIntf> res{};
      for (int sf = 0; sf < kNumSubfr; ++sf)
        residualSubfr(predcoefs[static_cast<size_t>(sf)], winN, sf, res.data() + sf * kSubfr);
      const auto outs = runCelp(predcoefs, res, cs.blockLags, kPercEmphV, 1);
      ip.pulses = buildPulseParams(mainPulses(outs));
      for (size_t sf = 0; sf < kNumSubfr; ++sf) {
        ip.pitchGainIdx[sf] = std::clamp<int>(outs[sf].acbIdx[kCelpRateMain], 0, 15);
        ip.pitchFiltIdx[sf] = ip.pulses.subfr[sf] > 0 ? std::max<int>(outs[sf].gainIdx[kCelpRateMain], 0) : -1;
      }
      ip.blocksegIdx = pr.blocksegIdx;
      ip.laginds = pr.laginds;
      ip.lsf = {.stage1 = 1, .grid = grid, .stage2 = stage2, .extra = 0};
      committed = reconstructNlsf(1, 0, grid, stage2,
                                  havePrevNlsf ? std::span<const float>(prevNlsf) : std::span<const float>());
      isVoiced = true;
    } else {
      double r0 = 0.0;
      for (int i = 0; i < kIntf; ++i) r0 += win[kOrder + i] * win[kOrder + i];
      if (r0 <= 0.0) {
        // Silent: the CELP state still advances (on zeros) to stay in step.
        std::array<Pred, kNumSubfr> flat{};
        for (Pred& p : flat) p[0] = 1.0f;
        (void)runCelp(flat, {}, {}, kPercEmphUv, 0);
        std::array<int, 16> sym{};
        for (int k = 0; k < 16; ++k) sym[static_cast<size_t>(k)] = tables::lsf().numQlvls[0][0][0][k] / 2;
        const auto [gm, gd] = rateControlGains(0.0);
        ip = {};
        ip.lsf = {.stage1 = 0, .grid = 0, .stage2 = sym, .extra = 0};
        ip.gainMain = gm;
        ip.gainDelta = gd;
        ip.nrgRes = {-1, -1, -1, -1};
        committed =
            reconstructNlsf(0, 0, 0, sym, havePrevNlsf ? std::span<const float>(prevNlsf) : std::span<const float>());
      } else {
        int grid = 0;
        std::array<int, 16> stage2{};
        const Nlsf brec = quantize(0, grid, stage2);
        // Interpolation index 1 when it lowers the residual (only on the wire for active voice).
        const auto residualFor = [&](int idx, std::array<Pred, kNumSubfr>& pc, std::array<float, kIntf>& res) {
          Nlsf ilsf{};
          pc = toPred(lpcInterpol(brec, prevLsfq_, idx, ilsf));
          float sumRms = 0.0f;
          for (int sf = 0; sf < kNumSubfr; ++sf) {
            float* r = res.data() + sf * kSubfr;
            residualSubfr(pc[static_cast<size_t>(sf)], winN, sf, r);
            float e = 0.0f;
            for (int i = 0; i < kSubfr; ++i) e += r[i] * r[i];
            sumRms += std::sqrt(e + 1e-30f);
          }
          return sumRms;
        };
        std::array<Pred, kNumSubfr> pc0{}, pc1{};
        std::array<float, kIntf> res0{}, res1{};
        const float rms0 = residualFor(0, pc0, res0);
        int interpolIdx = 0;
        if (cs.codedAsActiveVoice && residualFor(1, pc1, res1) < rms0 * 0.998f) {
          interpolIdx = 1;
          pc0 = pc1;
          res0 = res1;
        }
        const auto outs = runCelp(pc0, res0, {}, kPercEmphUv, 0);
        ip.pulses = buildPulseParams(mainPulses(outs));
        // The unvoiced level: the residual energy quantizer (the wire gain block is its layout).
        std::array<float, 4> nrgres{};
        for (int sf = 0; sf < kNumSubfr; ++sf) {
          float e = 0.0f;
          for (int i = 0; i < kSubfr; ++i)
            e += res0[static_cast<size_t>(sf * kSubfr + i)] * res0[static_cast<size_t>(sf * kSubfr + i)];
          nrgres[static_cast<size_t>(sf)] = e / static_cast<float>(kSubfr);
        }
        const NrgResQuant nq = quantNrgRes4(nrgres);
        ip.gainMain = nq.frameQi;
        ip.gainDelta = nq.shapeQi;
        for (size_t sf = 0; sf < kNumSubfr; ++sf)
          ip.nrgRes[sf] = ip.pulses.subfr[sf] > 0 ? outs[sf].gainIdx[kCelpRateMain] : -1;
        ip.lsf = {.stage1 = 0, .grid = grid, .stage2 = stage2, .extra = interpolIdx};
        committed = reconstructNlsf(0, 0, grid, stage2,
                                    havePrevNlsf ? std::span<const float>(prevNlsf) : std::span<const float>());
      }
    }
    prevNlsf = committed;
    havePrevNlsf = true;
    prevLsfq_ = committed;
    prevVoiced_ = isVoiced;
    if (f == 2) pitchEst_.resetCond();  // the lag predictor restarts every packet
  }

  std::copy(x.end() - static_cast<std::ptrdiff_t>(hist_.size()), x.end(), hist_.begin());
  std::copy(hp.end() - kLpcHistLen, hp.end(), lpcHist_.begin());
  std::copy(hp.end() - kPitchLagMax, hp.end(), hpPitchHist_.begin());
  // 16 kHz, 60 ms, config 0: VAD bit for speech, bit 1 when only the hangover keeps it active.
  fp.codedAsActiveVoice = vad.codedAsActiveVoice;
  fp.toc = vad.speechDetected ? 0x50 : vad.codedAsActiveVoice ? 0x12 : 0x10;
}

// ---- encode.rs ----

namespace {

void encodeLsf(RangeEncoder& enc, LsfState& st, int intf, const LsfIndices& lsf, bool active) {
  const tables::Lsf& t = tables::lsf();
  const int sel = intf == 0 ? 0 : st.prevStage1 != 0 ? 2 : 1;
  const int stage1 = lsf.stage1;
  if (active) enc.encodeCdf(stage1, t.lsfSel[sel]);
  const bool m = intf != 0 && stage1 == st.prevStage1;
  if (!m) st.prevGainIdx = st.prevFiltIdx = st.prevLag = st.prevFracLag = st.prevLagblk = st.prevLagidx = -1;
  st.prevStage1 = stage1;
  const std::span<const uint16_t> gridCdf = m ? (stage1 != 0 ? std::span<const uint16_t>(t.cmfCond[1]) : t.cmfCond[0])
                                              : (stage1 != 0 ? std::span<const uint16_t>(t.cmf[1]) : t.cmf[0]);
  enc.encodeCdf(lsf.grid, gridCdf);
  st.prevMatch = m;
  st.havePrev = true;
  for (int k = 0; k < 16; ++k) enc.encodeCdf(lsf.stage2[static_cast<size_t>(k)], t.stage2(stage1, 0, lsf.grid, k));
  if (active) enc.encodeCdf(lsf.extra, t.lsfExtra);
}

void encodeSplit(RangeEncoder& enc, int count, int granularity, int s0) {
  const int lo = std::min(count, granularity), minSplit = std::max(count - granularity, 0);
  if (lo < minSplit || minSplit == lo) return;
  enc.encodeCdfWindow(s0 - minSplit, tables::cc().splitCmf(count), static_cast<size_t>(minSplit),
                      static_cast<size_t>(lo - minSplit + 2));
}

void encodePulses(RangeEncoder& enc, int p4, int s1, const PulseParams& pp) {
  constexpr int p2 = 320, p3 = 4;
  constexpr uint8_t kPulseCountByte[3] = {80, 160, 160};
  const int idx = p4 + s1;
  const int frameLen4k = (idx >= 0 && idx < 3 ? kPulseCountByte[idx] : 0) * p2 / 320;
  const int subfrLen16 = frameLen4k / p3;
  const int total = pp.total;
  const auto l = static_cast<uint32_t>(frameLen4k);
  const auto tri = [l](uint32_t k) {
    return utils::wrappingSub(utils::wrappingMul(k + 2, l + 1),
                              utils::wrappingMul(utils::wrappingSub(k, 1u), k + 131070) >> 1) &
           0xffff;
  };
  uint32_t ft = tri(l);
  if (ft == 0) ft = 1;
  enc.encode(total > 0 ? tri(static_cast<uint32_t>(total - 1)) : 0, tri(static_cast<uint32_t>(total)), ft);
  if (total == 0) return;

  const int finalSum = pp.subfr[0] + pp.subfr[1];
  const int initSum = std::max(total - subfrLen16 * 2, 0), lo = std::max(total - 80, 0);
  if (initSum < lo) return;
  const int hiBound = total - lo;
  if (initSum < hiBound)
    enc.encodeCdfWindow(finalSum - initSum, tables::cc().splitCmf(total), static_cast<size_t>(initSum - lo),
                        static_cast<size_t>(hiBound - initSum + 2));
  if (finalSum > 0) encodeSplit(enc, finalSum, subfrLen16, pp.subfr[0]);
  if (finalSum < total) encodeSplit(enc, total - finalSum, subfrLen16, pp.subfr[2]);

  // Magnitudes: replay the run-length symbols through the decoder's loop.
  int magIdx = 0;
  for (int sf = 0; sf < p3; ++sf) {
    const int cnt = pp.subfr[static_cast<size_t>(sf)];
    if (cnt <= 0) continue;
    int pos = p2 / p3, c = cnt;
    for (int k = 0; k < cnt; ++k, --c) {
      const int oct = (pos + 7) / 8;
      const int m = magIdx < pp.numMagRuns ? pp.magRuns[static_cast<size_t>(magIdx)] : 0;
      ++magIdx;
      enc.encodeCdfWindow(m, tables::cc().runlenCmf(oct, c), static_cast<size_t>(oct * 8 - pos),
                          static_cast<size_t>(pos + 1));
      if (m > 0 || k == 0) pos -= m;
    }
  }
  for (int i = 0; i < pp.numSignSyms; ++i)
    enc.encodeRawSymbol(pp.signSyms[static_cast<size_t>(i)].sym, pp.signSyms[static_cast<size_t>(i)].nbits);
}

void encodeGains(RangeEncoder& enc, const std::array<int, 4>& subfr, const InternalParams& ip) {
  const tables::Cc& cc = tables::cc();
  enc.encodeCdf(ip.gainMain, cc.nrgresGain4);
  enc.encodeCdf(ip.gainDelta, cc.nrgresShape4);
  // The same gain reconstruction and slice shift decodeGains uses.
  const auto reconAt = [&](uint32_t addr) {
    const uint32_t off = utils::wrappingSub(addr, cc.gainReconBase);
    return off / 2 < tables::kGainReconLen && off % 2 == 0 ? cc.gainRecon[off / 2] : 0;
  };
  const int base7 = ip.gainMain * reconAt(utils::wrappingAdd(cc.gainReconBase, 4u)) - 0x154000;
  for (int sf = 0; sf < 4; ++sf) {
    const int cnt = subfr[static_cast<size_t>(sf)];
    if (cnt <= 0) continue;
    const int gq =
        base7 +
        (reconAt(utils::wrappingAdd(0xf35f0u, utils::wrappingMul(static_cast<uint32_t>(sf + 4 * ip.gainDelta), 2u)))
         << 4);
    const int bucket = cnt >= 30 ? 3 : (cnt & 0xffff) / 10;
    const int g = std::max((gq + 8192) >> 14, -85);
    const int minOffset = -((g >> 31) & g);
    enc.encodeCdf(ip.nrgRes[static_cast<size_t>(sf)], std::span(cc.fcbgOffset[2 * 4 + bucket] + minOffset, 92));
  }
}

void encodePitch(RangeEncoder& enc, LsfState& st, const std::array<int, 4>& subfr, const InternalParams& ip) {
  const tables::Cc& cc = tables::cc();
  int gainAccum = 0;
  for (size_t sf = 0; sf < 4; ++sf) {
    const int gi = ip.pitchGainIdx[sf];
    const int row = st.prevGainIdx + 1;
    enc.encodeCdf(gi, row >= 0 && row < 17 ? std::span<const uint16_t>(cc.acbgainsHr + row * 17, 17)
                                           : std::span<const uint16_t>());
    st.prevGainIdx = gi;
    if (gi >= 0 && gi < 16) gainAccum += cc.acbgainsCbHrQ14[gi * 2] + 2 * cc.acbgainsCbHrQ14[gi * 2 + 1];
    if (subfr[sf] > 0) {
      const int fi = ip.pitchFiltIdx[sf];
      const int start = 34 - 1 - st.prevFiltIdx;
      enc.encodeCdf(fi, st.prevFiltIdx == -1
                            ? std::span<const uint16_t>(cc.fcbgainsV)
                            : (start >= 0 && start + 35 <= 68 ? std::span<const uint16_t>(cc.fcbgainsVDelta + start, 35)
                                                              : std::span<const uint16_t>()));
      st.prevFiltIdx = fi;
    }
  }
  const int avgGain = gainAccum / 4;
  const int mode = avgGain < 10007 ? 0 : avgGain < 14085 ? 1 : 2;
  encodeLags(enc, ip.blocksegIdx, ip.laginds, st.prevLagblk, st.prevLagidx, mode);
  std::tie(st.prevLagblk, st.prevLagidx) = lagsPredictorAfter(ip.blocksegIdx, ip.laginds);
}

}  // namespace

Result<size_t> Encoder::encodeClean(std::span<const int16_t> vadPcm, std::span<uint8_t> out) noexcept {
  if (out.size() < kMaxPacketBytes) return std::unexpected(Error::OutputTooSmall);
  Analysis fp;
  analyze(vadPcm, fp);
  // The body after the TOC; storage 1 + 512 bytes as in the Rust encoder.
  std::array<uint8_t, kMaxPacketBytes> body{};
  RangeEncoder enc(body);
  LsfState st;
  const int p4 = fp.codedAsActiveVoice ? 1 : 0;
  for (const InternalParams& ip : fp.internal) {
    encodeLsf(enc, st, static_cast<int>(&ip - fp.internal.data()), ip.lsf, fp.codedAsActiveVoice);
    encodePulses(enc, p4, ip.lsf.stage1, ip.pulses);
    if (ip.lsf.stage1 == 1) encodePitch(enc, st, ip.pulses.subfr, ip);
    else encodeGains(enc, ip.pulses.subfr, ip);
  }
  enc.done();
  if (enc.err() != 0) return std::unexpected(Error::BufferOverflow);
  const size_t n = enc.consumedLen();
  out[0] = fp.toc;
  std::copy_n(body.begin(), n, out.begin() + 1);
  return 1 + n;
}

}  // namespace wa::voip::mlow
