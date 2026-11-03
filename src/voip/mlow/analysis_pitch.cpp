// Port of whatsapp-rust wacore/src/voip/mlow/smpl_pitch_enc.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
#include "voip/mlow/analysis_pitch.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>

#include "voip/mlow/analysis_vad.h"
#include "voip/mlow/common.h"
#include "voip/mlow/math.h"
#include "voip/mlow/tables.h"

namespace wa::voip::mlow {
namespace {

constexpr int kFsKhz = 16, kStage1FsKhz = 8, kCoarseFsKhz = 16, kTotInterpDelay = 6;
constexpr int kNumSubframes = kPitchSubframes;
constexpr int kMinPitchMs = 2, kMaxPitchMs = 20;
constexpr int kMinPitchLen = kMinPitchMs * kFsKhz, kMaxPitchLen = kMaxPitchMs * kFsKhz;
constexpr int kMinPitchStage1 = kMinPitchMs * kStage1FsKhz - kTotInterpDelay;  // 10
constexpr int kMaxPitchStage1 = kMaxPitchMs * kStage1FsKhz + kTotInterpDelay;  // 166
constexpr float kPitchShortWght1 = 0.04f, kSpecHarmBias = 2.5f, kPrevWghtSpan = 0.15f, kRateWghtHr = 0.022f;
constexpr int kLagSubfrLen = 40, kLagSubfrLenStage1 = kStage1FsKhz * kLagSubfrLen / kFsKhz;  // 20
constexpr int kPitchBlockMs = 2, kLookahead = 7;
constexpr int kNumBlocks = tables::kPitchNumBlocks, kPitchBlock = kPitchBlockMs * kFsKhz;  // 32
constexpr int kNumLagsStage1 = kMaxPitchStage1 - kMinPitchStage1 + 1;                      // 157
constexpr int kNumLagsCoarse = kCoarseFsKhz * (kMaxPitchMs - kMinPitchMs);                 // 288
constexpr int kNumLagsFs = kFsKhz * (kMaxPitchMs - kMinPitchMs);                           // 288
constexpr int kDownsampDelay = 7, kInterpolDelayC = 4;
constexpr int kMaxSeglen = 4, kLagindCacheLen = kNumSubframes * kMaxSeglen * kNumBlocks;

// MA1 {1, -1} then AR1 {1, -0.96}, zero state, the AR 5-wide with precomputed powers.
void hpFilter(const float* x, int n, float* out) {
  float sm = 0.0f;
  for (int i = 0; i < n; ++i) {
    out[i] = x[i] - sm;
    sm = x[i];
  }
  const float ar1 = 0.96f, ar1_2 = ar1 * ar1, ar1_3 = ar1 * ar1_2, ar1_4 = ar1 * ar1_3, ar1_5 = ar1 * ar1_4;
  float y = 0.0f;
  int i = 0;
  for (; i + 4 < n; i += 5) {
    const float x0 = out[i], x1 = out[i + 1], x2 = out[i + 2], x3 = out[i + 3], x4 = out[i + 4];
    out[i + 4] = x4 + ar1 * x3 + ar1_2 * x2 + ar1_3 * x1 + ar1_4 * x0 + ar1_5 * y;
    out[i] = x0 + ar1 * y;
    out[i + 1] = x1 + ar1 * x0 + ar1_2 * y;
    out[i + 2] = x2 + ar1 * x1 + ar1_2 * x0 + ar1_3 * y;
    out[i + 3] = x3 + ar1 * x2 + ar1_2 * x1 + ar1_3 * x0 + ar1_4 * y;
    y = out[i + 4];
  }
  for (; i < n; ++i) {
    y = out[i] + y * ar1;
    out[i] = y;
  }
}

constexpr float kDownsampFilt[2 * kDownsampDelay + 1] = {-0.045472838f, 0.0f, 0.06366198f,  0.0f, -0.10610329f, 0.0f,
                                                         0.31830987f,   0.5f, 0.31830987f,  0.0f, -0.10610329f, 0.0f,
                                                         0.06366198f,   0.0f, -0.045472838f};

int downsample(const float* in, int l, float* out) {
  const int d = kDownsampDelay, n = (l - 2 * d) / 2;
  for (int j = 0; j < n; ++j) {
    float t = in[2 * j + d] * kDownsampFilt[d];
    for (int i = 0; i < d; i += 2) t += (in[2 * j + i] + in[2 * j + 2 * d - i]) * kDownsampFilt[i];
    out[j] = t;
  }
  return n;
}

constexpr float kInterpolFiltC[2 * kInterpolDelayC] = {-0.0024414062f, 0.023925781f,  -0.119628906f, 0.59814453f,
                                                       0.59814453f,    -0.119628906f, 0.023925783f,  -0.0024414062f};

// 2x upsample backwards in place: even taps copy, odd taps average (E) or interpolate (C).
void upsampECore(float* buf, int xEnd, int yEnd, int len) {
  for (int k = 0, xi = xEnd, yi = yEnd; k < len; ++k, --xi) {
    buf[yi--] = (buf[xi] + buf[xi + 1]) * 0.5f;
    buf[yi--] = buf[xi];
  }
}
void upsampCCore(float* buf, int xEnd, int yEnd, int len) {
  for (int k = 0, xi = xEnd, yi = yEnd; k < len; ++k, --xi) {
    float t = 0.0f;
    for (int j = 0; j < kInterpolDelayC; ++j)
      t += (buf[xi + j - (kInterpolDelayC - 1)] + buf[xi + kInterpolDelayC - j]) * kInterpolFiltC[j];
    buf[yi--] = t;
    buf[yi--] = buf[xi];
  }
}

float sumSq(const float* x, int n) {
  float s = 0.0f;
  for (int i = 0; i < n; ++i) s += x[i] * x[i];
  return s;
}
float dot(const float* a, const float* b, int n) {
  float s = 0.0f;
  for (int i = 0; i < n; ++i) s += a[i] * b[i];
  return s;
}

// The first index of the maximum.
int getMaxi(const float* x, int n) {
  int bi = 0;
  float best = x[0];
  for (int i = 1; i < n; ++i)
    if (x[i] > best) best = x[i], bi = i;
  return bi;
}

// Energies of the windows ending just before each lag in [minpitch, maxpitch].
int calcE1(const float* buf, int t, int minpitch, int maxpitch, int len, float* e1) {
  const int numlags = maxpitch - minpitch + 1, reg0 = t - minpitch;
  e1[0] = std::fmax(sumSq(buf + reg0, len), 1e-9f);
  for (int i = 1; i < numlags; ++i) {
    const float rm = buf[reg0 - i], rs = buf[reg0 + len - i];
    e1[i] = std::fmax(e1[i - 1] + rm * rm - rs * rs, 1e-9f);
  }
  return numlags;
}
int calcE1Extended(const float* buf, int bufLen, int minpitch, int maxpitch, int len, float* e1) {
  return calcE1(buf, bufLen - len, minpitch, maxpitch + (kNumSubframes - 1) * len, len, e1);
}

float ecEncodeBits(uint32_t fl, uint32_t fh, uint32_t ft) {
  const float p = (static_cast<float>(fh) - static_cast<float>(fl)) / static_cast<float>(ft);
  return p <= 0.0f ? 0.0f : -m::log2f(p);
}

// The lag coding walk, shared by the bit count and the wire encode: symbol(fl, fh, ft).
template <class Symbol>
void walkLags(int bsx, const int* laginds, int prevLagblk, int prevLagidx, int mode, Symbol symbol) {
  const tables::Pitch& t = tables::pitch();
  const int ixJulia = t.blocksegs2idx[bsx];
  constexpr int blocksize = kPitchBlockMs * kFsKhz * 2;  // 64
  const int nblocks = t.segLen[bsx];
  const uint8_t* blocks = t.segBlocks[bsx];
  const uint8_t* seglens = t.segLens[bsx];
  if (prevLagblk < 0) {
    const uint16_t* cmf = t.blocksegIdxCmf;
    symbol(cmf[ixJulia - 1], cmf[ixJulia], cmf[tables::kNumBlockSegs], false);
  } else {
    const uint16_t* cmf = t.blockTransitionCmf[prevLagblk];
    const int b0 = blocks[0];
    symbol(cmf[b0], cmf[b0 + 1], cmf[kNumBlocks], false);
    const int startIx = t.firstblockRange[b0][0], cmfLen = t.firstblockRange[b0][1] - t.firstblockRange[b0][0] + 1;
    const uint16_t* c = t.blocksegIdxCmf + startIx;
    symbol(c[ixJulia - startIx - 1] - c[0], c[ixJulia - startIx] - c[0], c[cmfLen] - c[0], false);
  }
  int blk = blocks[0];
  int startSeg = 0, ix = 0;
  if (!(prevLagblk > -1 && blk - prevLagblk >= -1 && blk - prevLagblk <= 2)) {
    // The first lag, uniform over the block (6 bits).
    const auto idxMod = static_cast<uint32_t>(laginds[ix] - blk * blocksize);
    symbol(idxMod, idxMod + 1, blocksize, true);
    prevLagblk = blk;
    prevLagidx = laginds[ix];
    ix += seglens[0];
    startSeg = 1;
  }
  const uint16_t* delta = t.deltaLagCmfs[mode];
  for (int k = startSeg; k < nblocks; ++k) {
    blk = blocks[k];
    const int idx = laginds[ix];
    ix += seglens[k];
    const int deltaBlk = blk - prevLagblk, deltaIdx = idx - prevLagidx;
    const int prevMod = prevLagidx - prevLagblk * blocksize;
    const int rangeStart = -prevMod + deltaBlk * blocksize;
    const int base = rangeStart + 2 * blocksize - 1, s = deltaIdx - rangeStart;
    const uint32_t p0 = delta[base];
    symbol(delta[base + s] - p0, delta[base + s + 1] - p0, delta[base + blocksize] - p0, false);
    prevLagblk = blk;
    prevLagidx = idx;
  }
}

float encodeLagsBits(int bsx, const int* laginds, int prevLagblk, int prevLagidx, int mode) {
  float bits = 0.0f;
  walkLags(bsx, laginds, prevLagblk, prevLagidx, mode, [&](uint32_t fl, uint32_t fh, uint32_t ft, bool uniform) {
    bits += uniform ? 6.0f : ecEncodeBits(fl, fh, ft);
  });
  return bits;
}

float prevLagBias(const PitchEstState& st, float lag, float previousWeight) {
  const float diff = std::fabs(lag - st.prevLag), thres = kPrevWghtSpan * st.prevLag;
  return diff < thres ? st.prevPitchCorr * (1.0f - diff / thres) * previousWeight : 0.0f;
}

// Harmonicity with a per-survivor memo keyed by the harmonic bin.
float harmonicityCached(float avgLag, const PowerSpectrum& f2w, std::array<float, 50>& cache, bool reset) {
  constexpr float kUndef = -10000.0f;
  if (reset) cache.fill(kUndef);
  const float invF2StepHz = 2.0f * static_cast<float>(kFLen - 1) / 16000.0f;
  const float harmHz = 16000.0f / avgLag;
  const int ix = rustCastI32(std::round(harmHz * 2.0f * invF2StepHz));
  if (ix < 0 || static_cast<size_t>(ix) >= cache.size()) return harmStrengthAt(avgLag, f2w);
  float& c = cache[static_cast<size_t>(ix)];
  if (c > kUndef) return c;
  return c = harmStrengthAt(avgLag, f2w);
}

constexpr int kCap = (2 * kFsKhz / kStage1FsKhz) * kNumLagsStage1 * kNumSubframes + 64;

struct Scratch {
  std::array<float, kMaxLtpBufLen + kDownsampDelay + 64> stage1{};
  std::array<float, (kMaxLtpBufLen + kDownsampDelay) / 2 + 8> stage1Ds{};
  std::array<float, kNumLagsStage1 + (kNumSubframes - 1) * kLagSubfrLenStage1> e1{};
  std::array<float, kNumLagsFs + 1 + (kNumSubframes - 1) * kLagSubfrLen + 64> e1Fs{};
  std::array<float, kCap> c{}, e{};
  std::array<float, kNumLagsCoarse * kNumSubframes * 2 + 64> h{};
};

}  // namespace

PitchEstimate estimatePitch(PitchEstState& st, std::span<const float, kMaxLtpBufLen> ltpBuf, const PowerSpectrum& f2,
                            bool codedAsActiveVoice, const PitchSearch& search) noexcept {
  const tables::Pitch& tab = tables::pitch();
  constexpr int numsubfrs = kNumSubframes, l = kMaxLtpBufLen;
  if (!codedAsActiveVoice) {
    const auto minLag = static_cast<float>(kMinPitchMs * kFsKhz);
    st = {.prevLag = 0.0f, .prevPitchCorr = 0.0f, .prevLagblk = -1, .prevLagidx = -1};
    PitchEstimate r;
    r.lags.fill(minLag);
    r.avgLag = minLag;
    return r;
  }
  thread_local Scratch sc;  // ponytail: ~60 KB per thread, kept off the stack; move into the encoder if it matters
  sc = {};
  float* c = sc.c.data();
  float* e = sc.e.data();
  float* h = sc.h.data();

  // HP into stage1 after kDownsampDelay leading zeros.
  constexpr int offset = kDownsampDelay;
  hpFilter(ltpBuf.data(), l, sc.stage1.data() + offset);
  const float* hp = sc.stage1.data() + offset;  // l - lookahead samples of HP signal
  const int stage1Len = downsample(sc.stage1.data(), l + offset, sc.stage1Ds.data());

  calcE1Extended(sc.stage1Ds.data(), stage1Len, kMinPitchStage1, kMaxPitchStage1, kLagSubfrLenStage1, sc.e1.data());
  std::array<float, kNumSubframes> e2{};
  // Stage-1 cross-correlation (20-sample dots) straight into the head of c, and the target energies.
  for (int sf = 0, t = stage1Len - kLagSubfrLenStage1 * numsubfrs; sf < numsubfrs; ++sf, t += kLagSubfrLenStage1) {
    const float* tgt = sc.stage1Ds.data() + t;
    const int reg0 = t - kMinPitchStage1;
    for (int i = 0; i < kNumLagsStage1; ++i) c[sf * kNumLagsStage1 + i] = dot(tgt, sc.stage1Ds.data() + reg0 - i, 20);
    e2[static_cast<size_t>(sf)] = std::fmax(dot(tgt, tgt, 20), 1e-9f);
  }
  for (int sf = 0; sf < numsubfrs; ++sf) {
    const float sqrtE2 = std::sqrt(e2[static_cast<size_t>(sf)] + 1e-30f);
    const float* e1sf = sc.e1.data() + (numsubfrs - 1 - sf) * kLagSubfrLenStage1;
    for (int i = 0; i < kNumLagsStage1; ++i) {
      const float t = 0.5f * (std::sqrt(e1sf[i] + 1e-30f) + sqrtE2);
      e[sf * kNumLagsStage1 + i] = t * t;
    }
  }

  // Up to the coarse (16 kHz) resolution, in place, high subframe first.
  int minpitchC = kMinPitchStage1, numlagsC = kNumLagsStage1, minpitchE = kMinPitchStage1, numlagsE = kNumLagsStage1;
  const auto upsampE = [&](float* buf, int& minpitch, int& numlags) {
    const int nin = numlags, nout = (nin - 1) * 2;
    for (int sf = numsubfrs - 1; sf >= 0; --sf) upsampECore(buf, sf * nin + nin - 2, sf * nout + nout - 1, nin - 1);
    numlags = nout;
    minpitch *= 2;
  };
  if (search.lowComplexity) {
    upsampE(c, minpitchC, numlagsC);
  } else {
    const int nin = numlagsC, nout = (nin - kInterpolDelayC) * 2;
    for (int sf = numsubfrs - 1; sf >= 0; --sf)
      upsampCCore(c, sf * nin + nin - 1 - kInterpolDelayC, sf * nout + nout - 1, nin - (kInterpolDelayC * 2 - 1));
    numlagsC = nout;
    minpitchC *= 2;
  }
  upsampE(e, minpitchE, numlagsE);

  const int offsetC0 = kCoarseFsKhz * kMinPitchMs - minpitchC, offsetE0 = kCoarseFsKhz * kMinPitchMs - minpitchE;
  for (int sf = 0; sf < numsubfrs; ++sf)
    for (int i = 0; i < kNumLagsCoarse; ++i)
      h[sf * kNumLagsCoarse + i] = c[sf * numlagsC + offsetC0 + i] / e[sf * numlagsE + offsetE0 + i];

  // Block maxima, then the block-track survivors.
  constexpr int pitchblockCoarse = kPitchBlockMs * kCoarseFsKhz;
  float hblk[kNumSubframes][kNumBlocks];
  for (int sf = 0; sf < numsubfrs; ++sf)
    for (int b = 0; b < kNumBlocks; ++b) {
      const float* x = h + sf * kNumLagsCoarse + b * pitchblockCoarse;
      float mx = x[0];
      for (int i = 1; i < pitchblockCoarse; ++i)
        if (x[i] > mx) mx = x[i];
      hblk[sf][b] = mx;
    }
  constexpr int blocksizeFs = kPitchBlock * 2;
  const float reductionFactor = 0.7f, deltaWght = search.deltaWeight / static_cast<float>(blocksizeFs);
  std::array<float, kNumSubframes> sfWght{};
  float sumE2 = 0.0f;
  for (const float v : e2) sumE2 += v;
  for (size_t sf = 0; sf < kNumSubframes; ++sf) sfWght[sf] = e2[sf] / sumE2;
  std::array<float, tables::kNumBlockTracks> utils{};
  for (int i = 0; i < tables::kNumBlockTracks; ++i) {
    float corr = 0.0f;
    for (int sf = 0; sf < numsubfrs; ++sf) corr += hblk[sf][tab.track[i][sf]] * sfWght[static_cast<size_t>(sf)];
    const float shortLagBias =
        (static_cast<float>(kMaxPitchLen) / ((tab.meanblock[i] + 1.5f) * static_cast<float>(kPitchBlock)) - 1.0f) *
        kPitchShortWght1;
    utils[static_cast<size_t>(i)] = 1.0f / (1.1f - corr) -
                                    reductionFactor * static_cast<float>(kPitchBlock) * deltaWght * tab.trackdeltas[i] +
                                    shortLagBias;
  }
  // The k largest, lowest index first among equals, in selection order.
  std::array<int, tables::kNumBlockTracks> trackIdx{};
  std::array<bool, tables::kNumBlockTracks> taken{};
  int numTracks = 0;
  for (int k = 0; k < std::min(search.survivors, tables::kNumBlockTracks); ++k) {
    int bi = -1;
    float best = -3.40282347e+38f;
    for (int n = 0; n < tables::kNumBlockTracks; ++n)
      if (!taken[static_cast<size_t>(n)] && (bi < 0 || utils[static_cast<size_t>(n)] > best))
        best = utils[static_cast<size_t>(n)], bi = n;
    if (bi < 0) break;
    taken[static_cast<size_t>(bi)] = true;
    trackIdx[static_cast<size_t>(numTracks++)] = bi;
  }

  // Full-resolution E1 over the HP signal.
  calcE1Extended(hp, l - kLookahead, minpitchE, minpitchE + numlagsE - 1, kLagSubfrLen, sc.e1Fs.data());
  std::array<uint16_t, kNumSubframes> uniqueblocks{};
  for (int k = 0; k < numTracks; ++k)
    for (size_t sf = 0; sf < kNumSubframes; ++sf)
      uniqueblocks[sf] |= static_cast<uint16_t>(1u << tab.track[trackIdx[static_cast<size_t>(k)]][sf]);

  const float hThres = search.lowComplexity ? 0.0f : 0.25f;
  const int offsetC = kMinPitchMs * kFsKhz - minpitchC, offsetE = kMinPitchMs * kFsKhz - minpitchE;
  for (int sf = 0; sf < numsubfrs; ++sf) {
    const int cPtr = offsetC + sf * numlagsC, ePtr = offsetE + sf * numlagsE;
    const int e1Ptr = offsetE + (numsubfrs - 1 - sf) * kLagSubfrLen, hPtr = sf * kNumLagsFs;
    const int ltpOff = (l - kLookahead) + (sf - numsubfrs) * kLagSubfrLen;
    const float e2sf = std::fmax(dot(hp + ltpOff, hp + ltpOff, 40), 1e-9f);
    e2[static_cast<size_t>(sf)] = e2sf;
    const float sqrtE2 = std::sqrt(e2sf + 1e-30f);
    for (int b = 0; b < kNumBlocks; ++b) {
      if ((uniqueblocks[static_cast<size_t>(sf)] & (1u << b)) == 0) continue;
      float sqrtE1[kPitchBlock + 1];
      for (int i = 0; i <= kPitchBlock; ++i)
        sqrtE1[i] = std::sqrt(sc.e1Fs[static_cast<size_t>(e1Ptr + b * kPitchBlock + i)] + 1e-30f);
      for (int i = 0; i <= kPitchBlock; ++i) {
        const float t = 0.5f * (sqrtE1[i] + sqrtE2);
        e[ePtr + b * kPitchBlock + i] = 0.5f * t * t;
      }
      for (int i = 0; i < kPitchBlock; ++i)
        if (h[hPtr + b * kPitchBlock + i] > hThres) {
          const int lag = kMinPitchLen + b * kPitchBlock + i;
          c[cPtr + b * kPitchBlock + i] = 0.5f * dot(hp + ltpOff, hp + ltpOff - lag, 40);
        }
    }
  }

  // Half-sample resolution around the survivor blocks, H high to low.
  const int strideC = kNumBlocks * 2 * kPitchBlock + offsetC, strideE = kNumBlocks * 2 * kPitchBlock + offsetE;
  for (int sf = numsubfrs - 1; sf >= 0; --sf) {
    const int cPtr = offsetC + sf * numlagsC, cFrac = offsetC + sf * strideC;
    const int ePtr = offsetE + sf * numlagsE, eFrac = offsetE + sf * strideE;
    const int hPtr = sf * 2 * kPitchBlock * kNumBlocks;
    for (int b = kNumBlocks - 1; b >= 0; --b) {
      if ((uniqueblocks[static_cast<size_t>(sf)] & (1u << b)) == 0) continue;
      const int eIn = ePtr + b * kPitchBlock, eOut = eFrac + b * 2 * kPitchBlock;
      upsampECore(e, eIn + kPitchBlock - 1, eOut + 2 * kPitchBlock - 1, kPitchBlock);
      const int cIn = cPtr + b * kPitchBlock, cOut = cFrac + b * 2 * kPitchBlock;
      if (search.lowComplexity) upsampECore(c, cIn + kPitchBlock - 1, cOut + 2 * kPitchBlock - 1, kPitchBlock);
      else upsampCCore(c, cIn + kPitchBlock - 1, cOut + 2 * kPitchBlock - 1, kPitchBlock);
      for (int i = 0; i < 2 * kPitchBlock; ++i) h[hPtr + b * 2 * kPitchBlock + i] = c[cOut + i] / e[eOut + i];
    }
  }

  // Fine search: per survivor track, per contour, per block, the argmax of H combined over the
  // segment (memoized on start subframe, segment length and block).
  std::array<std::array<int, kNumSubframes>, tables::kNumBlockSegs> lagindsSurv{};
  std::array<int, tables::kNumBlockSegs> bsxList{};
  int nlaginds = 0;
  std::array<int, kLagindCacheLen> cache;
  cache.fill(-1);
  for (int k = 0; k < numTracks; ++k) {
    const uint8_t* range = tab.blocksegsIx[trackIdx[static_cast<size_t>(k)]];
    for (int j = 0; j < range[1] && nlaginds < tables::kNumBlockSegs; ++j) {
      const int bsx = range[0] + j;
      std::array<int, kNumSubframes> row{};
      int startSf = 0;
      for (int n = 0; n < tab.segLen[bsx]; ++n) {
        const int seglen = tab.segLens[bsx][n], block = tab.segBlocks[bsx][n];
        const bool memo = startSf < kNumSubframes && seglen >= 1 && seglen <= kMaxSeglen && block < kNumBlocks;
        const int slot = memo ? (startSf * kMaxSeglen + (seglen - 1)) * kNumBlocks + block : -1;
        int bestI = slot >= 0 ? cache[static_cast<size_t>(slot)] : -1;
        if (bestI < 0) {
          float hComb[2 * kPitchBlock] = {};
          for (int sf = startSf; sf < startSf + seglen; ++sf) {
            const int hPtr = sf * 2 * kPitchBlock * kNumBlocks + block * 2 * kPitchBlock;
            for (int i = 0; i < 2 * kPitchBlock; ++i) hComb[i] += h[hPtr + i] * e2[static_cast<size_t>(sf)];
          }
          bestI = getMaxi(hComb, 2 * kPitchBlock);
          if (slot >= 0) cache[static_cast<size_t>(slot)] = bestI;
        }
        for (int sf = startSf; sf < startSf + seglen && sf < kNumSubframes; ++sf)
          row[static_cast<size_t>(sf)] = bestI + block * 2 * kPitchBlock;
        startSf += seglen;
      }
      lagindsSurv[static_cast<size_t>(nlaginds)] = row;
      bsxList[static_cast<size_t>(nlaginds++)] = bsx;
    }
  }

  // Final search.
  const float rateWght = search.lowRate ? 0.028f : kRateWghtHr;
  const PowerSpectrum f2w = buildF2w(f2);
  const int maxIx = getMaxi(sfWght.data(), numsubfrs);
  std::array<float, 50> harmCache{};
  float bestUtil = 0.0f, bestPitchcorr = 0.0f;
  int bestSurv = 0;
  for (int s = 0; s < nlaginds; ++s) {
    const auto& li = lagindsSurv[static_cast<size_t>(s)];
    float sumC = 0.0f, sumE = 0.0f;
    for (int sf = 0; sf < numsubfrs; ++sf) {
      sumC += c[offsetC + sf * strideC + li[static_cast<size_t>(sf)]];
      sumE += e[offsetE + sf * strideE + li[static_cast<size_t>(sf)]];
    }
    const float rateBias =
        encodeLagsBits(bsxList[static_cast<size_t>(s)], li.data(), st.prevLagblk, st.prevLagidx, 1) * rateWght;
    const float meanLag = static_cast<float>(li[static_cast<size_t>(maxIx)]) * 0.5f + static_cast<float>(kMinPitchLen);
    const float pitchcorr = sumC / sumE;
    const float firstLag = 0.5f * static_cast<float>(li[0]) + static_cast<float>(kMinPitchLen);
    const float lagBias = prevLagBias(st, firstLag, search.previousWeight);
    const float harmBias = kSpecHarmBias * harmonicityCached(meanLag, f2w, harmCache, s == 0);
    int deltas = 0;
    for (size_t i = 1; i < kNumSubframes; ++i) deltas += std::abs(li[i] - li[i - 1]);
    const float util =
        1.0f / (1.1f - pitchcorr) - deltaWght * static_cast<float>(deltas) + harmBias + lagBias - rateBias;
    if (s == 0 || util > bestUtil) bestUtil = util, bestSurv = s;
    if (s == 0 || pitchcorr > bestPitchcorr) bestPitchcorr = pitchcorr;
  }

  PitchEstimate r;
  const auto& best = lagindsSurv[static_cast<size_t>(bestSurv)];
  for (size_t sf = 0; sf < kNumSubframes; ++sf) {
    r.lags[sf] = static_cast<float>(best[sf]) * 0.5f + static_cast<float>(kMinPitchLen);
    r.laginds[sf] = best[sf];
  }
  r.pitchcorr = bestPitchcorr;
  r.avgLag = static_cast<float>(best[static_cast<size_t>(maxIx)]) * 0.5f + static_cast<float>(kMinPitchLen);
  r.harmStrength = harmonicityCached(r.avgLag, f2w, harmCache, false);
  r.blocksegIdx = bsxList[static_cast<size_t>(bestSurv)];
  st.prevLag = r.lags[kNumSubframes - 1];
  st.prevPitchCorr = bestPitchcorr;
  st.prevLagidx = best[kNumSubframes - 1];
  st.prevLagblk = st.prevLagidx / (2 * kPitchBlock);
  return r;
}

void encodeLags(RangeEncoder& enc, int blocksegIdx, const std::array<int, kPitchSubframes>& laginds, int prevLagblk,
                int prevLagidx, int mode) noexcept {
  walkLags(blocksegIdx, laginds.data(), prevLagblk, prevLagidx, mode,
           [&](uint32_t fl, uint32_t fh, uint32_t ft, bool) { enc.encode(fl, fh, ft); });
}

std::pair<int, int> lagsPredictorAfter(int blocksegIdx, const std::array<int, kPitchSubframes>& laginds) noexcept {
  const tables::Pitch& t = tables::pitch();
  return {t.segBlocks[blocksegIdx][t.segLen[blocksegIdx] - 1], laginds[kPitchSubframes - 1]};
}

}  // namespace wa::voip::mlow
