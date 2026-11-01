// Ports of whatsapp-rust wacore/src/voip/mlow/{smpl_decode,smpl_pulse,smpl_pitch,smpl_gains,
// smpl_nrgres}.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
// Where Rust would panic on an index a malformed packet controls, the table
// accessor here returns an empty span and the decode sets the error instead.
#include "voip/mlow/params_codec.h"

#include <algorithm>
#include <span>

#include "utils/wrapping.h"
#include "voip/mlow/common.h"
#include "voip/mlow/math.h"
#include "voip/mlow/tables.h"

namespace wa::voip::mlow {
namespace {

using utils::wrappingAdd;
using utils::wrappingMul;

// ---- the CcTables accessors (smpl_cc_tables.rs) ----

std::span<const uint16_t> nPulseCount(int idx) {
  const tables::Cc& c = tables::cc();
  switch (idx) {
    case 0: return c.nPulsesBgn;
    case 1: return c.nPulsesUv;
    case 2: return c.nPulsesV;
    default: return {};
  }
}

std::span<const uint16_t> acbgainRow(const uint16_t* table, int prev) {
  const int r = prev + 1;
  if (r < 0 || r >= 17) return {};
  return {table + r * 17, 17};
}

std::pair<int, int> acbgainWeights(const int16_t* table, int gi) {
  if (gi < 0 || gi >= 16) return {0, 0};
  return {table[gi * 2], table[gi * 2 + 1]};
}

std::span<const uint16_t> fcbgainVDelta(int prevFilt) {
  const int start = 34 - 1 - prevFilt;
  if (start < 0 || start + 35 > 68) return {};
  return {tables::cc().fcbgainsVDelta + start, 35};
}

std::span<const uint16_t> fcbgOffset(int tableIx, int bucket, int minOffset) {
  if (minOffset < 0 || minOffset + 92 > 177) return {};
  return {tables::cc().fcbgOffset[tableIx * 4 + bucket] + minOffset, 92};
}

// An int16 of the gain-reconstruction rodata at WASM address addr; 0 outside it.
int gainReconAt(uint32_t addr) {
  const tables::Cc& c = tables::cc();
  const uint32_t off = utils::wrappingSub(addr, c.gainReconBase);
  return off / 2 < tables::kGainReconLen && off % 2 == 0 ? c.gainRecon[off / 2] : 0;
}
int nrgStep(int cfg) { return gainReconAt(wrappingAdd(tables::cc().gainReconBase, static_cast<uint32_t>(cfg) * 2)); }
int gainRecon(bool p4, int idx) {
  return gainReconAt(wrappingAdd(p4 ? 0xf35f0u : 0xf3970u, wrappingMul(static_cast<uint32_t>(idx), 2u)));
}

// ---- the heap window (smpl_mem.rs) ----

// [addr, addr + n) inside one region, or nullptr.
const uint8_t* memBytes(uint32_t addr, size_t n) {
  for (const tables::MemRegion& r : tables::mem())
    if (addr >= r.base && addr - r.base + n <= r.data.size()) return r.data.data() + (addr - r.base);
  return nullptr;
}
uint8_t memU8(uint32_t addr) {
  const uint8_t* p = memBytes(addr, 1);
  return p ? *p : 0;
}
uint16_t memU16(uint32_t addr) {
  const uint8_t* p = memBytes(addr, 2);
  return p ? static_cast<uint16_t>(p[0] | p[1] << 8) : 0;
}
uint32_t memU32(uint32_t addr) {
  const uint8_t* p = memBytes(addr, 4);
  return p ? static_cast<uint32_t>(p[0] | p[1] << 8 | p[2] << 16) | static_cast<uint32_t>(p[3]) << 24 : 0;
}
int32_t memI32(uint32_t addr) { return static_cast<int32_t>(memU32(addr)); }

// decode_cdf on the n-entry CDF at addr, entries outside the window reading 0.
int decodeCdfMem(RangeDecoder& dec, uint32_t addr, size_t n) {
  if (const uint8_t* p = memBytes(addr, n * 2)) return dec.decodeCdfLe16({p, n * 2});
  std::array<uint16_t, 512> cdf{};
  n = std::min(n, cdf.size());  // the window's own sizes stay under 260
  for (size_t i = 0; i < n; ++i) cdf[i] = memU16(wrappingAdd(addr, static_cast<uint32_t>(i) * 2));
  return dec.decodeCdf(std::span(cdf).first(n));
}

// ---- pulses ----

// rodata 0xe8990: the pulse-count byte by [config * 3 + p4 + s1].
uint8_t mem8Static(uint32_t addr) {
  constexpr uint8_t kPulseCountByte[8] = {80, 160, 160, 16, 32, 32, 0, 0};
  return addr >= 0xe8990 && addr < 0xe8998 ? kPulseCountByte[addr - 0xe8990] : 0;
}

// func 3537: the pulses of `count` given to the first half.
int split3537(RangeDecoder& dec, int count, int granularity) {
  const int lo = std::min(count, granularity), minSplit = std::max(count - granularity, 0);
  if (lo < minSplit) return -1;
  if (minSplit == lo) return minSplit;
  const auto n = static_cast<size_t>(lo - minSplit + 2);
  return dec.decodeCdfWindow(tables::cc().splitCmf(count), static_cast<size_t>(minSplit), n) + minSplit;
}

}  // namespace

void advanceLsfState(LsfState& st, int intf, int stage1) noexcept {
  const bool m = intf != 0 && stage1 == st.prevStage1;
  if (!m) st.prevGainIdx = st.prevFiltIdx = st.prevLag = st.prevFracLag = st.prevLagblk = st.prevLagidx = -1;
  st.prevStage1 = stage1;
  st.prevMatch = m;
  st.havePrev = true;
}

LsfIndices decodeLsf(RangeDecoder& dec, LsfState& st, int config, int intf, bool active) noexcept {
  const tables::Lsf& t = tables::lsf();
  LsfIndices idx;
  // The voicing symbol doubles as the stage-1 selector; only on the wire for active voice.
  const int sel = intf == 0 ? 0 : st.prevStage1 != 0 ? 2 : 1;
  const int stage1 = active ? dec.decodeCdf(t.lsfSel[sel]) : 0;
  idx.stage1 = stage1;

  const bool m = intf != 0 && stage1 == st.prevStage1;
  if (!m) st.prevGainIdx = st.prevFiltIdx = st.prevLag = st.prevFracLag = -1;
  st.prevStage1 = stage1;

  const std::span<const uint16_t> gridCdf = m ? (stage1 != 0 ? std::span<const uint16_t>(t.cmfCond[1]) : t.cmfCond[0])
                                              : (stage1 != 0 ? std::span<const uint16_t>(t.cmf[1]) : t.cmf[0]);
  const int grid = dec.decodeCdf(gridCdf);
  idx.grid = grid;
  st.prevMatch = m;
  st.havePrev = true;

  for (int k = 0; k < 16; ++k) idx.stage2[static_cast<size_t>(k)] = dec.decodeCdf(t.stage2(stage1, config, grid, k));
  idx.extra = active ? dec.decodeCdf(t.lsfExtra) : 0;
  return idx;
}

PulseResult decodePulses(RangeDecoder& dec, int p2, int p3, int p4, int p6, int s1) noexcept {
  PulseResult res;
  p2 = std::clamp(p2, 0, kMaxFrameLen);
  const int idx = p4 + s1;
  const int bByte = mem8Static(wrappingAdd(0xe8990u, static_cast<uint32_t>(p6 * 3 + idx)));
  const int frameLen4k = bByte * p2 / 320;
  const int subfrLen16 = frameLen4k / p3;
  const int posPerSubfr = p2 / p3;

  // Pulse count.
  int total = 0;
  if (p6 != 0) {
    total = dec.decodeCdf(nPulseCount(idx));
  } else {
    // A triangular prior over [0, frameLen4k].
    const auto l = static_cast<uint32_t>(frameLen4k);
    const auto tri = [l](uint32_t k) {
      const uint32_t a = wrappingMul(k + 2, l + 1);
      const uint32_t b = wrappingMul(utils::wrappingSub(k, 1u), k + 131070) >> 1;
      return utils::wrappingSub(a, b) & 0xffff;
    };
    uint32_t ft = tri(l);
    if (ft == 0) ft = 1;
    const uint32_t val = dec.decode(ft);
    const uint32_t limit = l + 1;
    uint32_t prevCum = 0, k = 0;
    for (; k != limit; ++k) {
      const uint32_t cum = tri(k);
      if (prevCum <= val && val < cum) {
        dec.update(prevCum, cum, ft);
        break;
      }
      prevCum = cum;
    }
    total = static_cast<int>(k);
  }

  // Recursive binary split (the p3 == 4 path).
  std::array<int, 8> split{};
  if (total != 0) {
    int sum = std::max(total - subfrLen16 * 2, 0);
    const int lo = std::max(total - 80, 0);
    if (sum < lo) return res;  // the min_split assert: a parse error
    const int hiBound = total - lo;
    if (sum < hiBound) {
      const auto n = static_cast<size_t>(hiBound - sum + 2);
      sum += dec.decodeCdfWindow(tables::cc().splitCmf(total), static_cast<size_t>(sum - lo), n);
    }
    if (sum > 0) {
      split[0] = split3537(dec, sum, subfrLen16);
      split[1] = sum - split[0];
    }
    if (sum < total) {
      split[2] = split3537(dec, total - sum, subfrLen16);
      split[3] = (total - sum) - split[2];
    }
    if (split[0] == -1 || split[2] == -1) split = {};
  }
  const int take = std::clamp(p3, 0, 4);
  std::copy_n(split.begin(), take, res.subfr.begin());

  // Magnitudes: per-subframe run-length positions.
  std::array<int, kMaxFrameLen> posList{}, magList{};
  int pulseIdx = -1;
  for (int sf = 0; sf < p3 && sf < 8; ++sf) {
    const int cnt = split[static_cast<size_t>(sf)];
    if (cnt <= 0) continue;
    int runPos = posPerSubfr * sf, pos = posPerSubfr, c = cnt;
    for (int k = 0; k < cnt; ++k, --c) {
      if (pos < 0) break;  // a malformed frame must not drive a huge CDF length
      const int oct = (pos + 7) / 8;
      const auto start = static_cast<size_t>(oct * 8 - pos);
      const int mag = dec.decodeCdfWindow(tables::cc().runlenCmf(oct, c), start, static_cast<size_t>(pos + 1));
      if (mag > 0 || k == 0) {
        if (pulseIdx + 1 >= kMaxFrameLen)
          break;  // ponytail: Rust grows a Vec; 320 positions cannot be exceeded by
                  // a valid frame (frameLen4k <= 160 pulses)
        ++pulseIdx;
        runPos += mag;
        posList[static_cast<size_t>(pulseIdx)] = runPos;
        magList[static_cast<size_t>(pulseIdx)] = 1;
        pos -= mag;
      } else if (pulseIdx >= 0) {
        ++magList[static_cast<size_t>(pulseIdx)];
      }
    }
  }
  const int numPos = pulseIdx + 1;

  // Signs: up to 15 raw bits per batch, MSB first.
  for (int p = 0; p <= pulseIdx;) {
    const int nbits = std::min(numPos - p, 15);
    if (nbits <= 0) break;
    uint32_t bitfield = dec.decodeRawSymbol(static_cast<uint32_t>(nbits)) << (16 - nbits);
    for (int q = p; q < p + nbits; ++q) {
      magList[static_cast<size_t>(q)] *= static_cast<int>((bitfield >> 14) & 2) - 1;
      bitfield <<= 1;
    }
    p += nbits;
  }
  for (int i = 0; i < numPos; ++i) {
    const int pp = posList[static_cast<size_t>(i)];
    if (pp >= 0 && pp < p2) res.pulses[static_cast<size_t>(pp)] = magList[static_cast<size_t>(i)];
  }
  return res;
}

PitchResult decodePitch(RangeDecoder& dec, LsfState& st, int /*p2*/, int p3, int p6,
                        std::array<int, 4> subfr) noexcept {
  const tables::Cc& cc = tables::cc();
  PitchResult res;
  int gainAccum = 0;
  for (int sf = 0; sf < std::min(p3, 4); ++sf) {
    const int gi = dec.decodeCdf(acbgainRow(p6 != 0 ? cc.acbgainsLr : cc.acbgainsHr, st.prevGainIdx));
    res.gainIdx[static_cast<size_t>(sf)] = gi;
    st.prevGainIdx = gi;
    const auto [w0, w2] = acbgainWeights(p6 != 0 ? cc.acbgainsCbLrQ14 : cc.acbgainsCbHrQ14, gi);
    gainAccum += w0 + 2 * w2;
    if (subfr[static_cast<size_t>(sf)] > 0) {
      const int fi = st.prevFiltIdx == -1 ? dec.decodeCdf(cc.fcbgainsV) : dec.decodeCdf(fcbgainVDelta(st.prevFiltIdx));
      res.filtIdx[static_cast<size_t>(sf)] = fi;
      st.prevFiltIdx = fi;
    }
  }
  const int avgGain = gainAccum / p3;

  // Lag block: the contour window.
  const uint32_t pcfg = wrappingAdd(tables::kGClk, 0x5704u);
  const auto numContours = static_cast<int>(memU32(wrappingAdd(pcfg, 22240u)));
  const uint32_t lagCdf = memU32(wrappingAdd(pcfg, 22248u));
  const uint32_t contourMap = memU32(wrappingAdd(pcfg, 22244u));
  const uint32_t fracBase = memU32(wrappingAdd(pcfg, 22252u));
  const uint32_t deltaCdf = memU32(wrappingAdd(pcfg, 22268u));

  int lag = 0;
  if (st.prevLag < 0) {
    lag = decodeCdfMem(dec, lagCdf, static_cast<size_t>(std::max(numContours + 1, 0)));
  } else {
    const int di = decodeCdfMem(dec, wrappingAdd(deltaCdf, wrappingMul(static_cast<uint32_t>(st.prevLag), 20u)), 10);
    const int lo = memU8(wrappingAdd(0xe7ef0u, wrappingMul(static_cast<uint32_t>(di), 2u)));
    const int hi = memU8(wrappingAdd(0xe7ef0u, wrappingMul(static_cast<uint32_t>(di), 2u) + 1));
    const int rn = hi - lo + 2;
    if (rn < 2) {
      res.lag = -1;
      return res;
    }
    lag = decodeCdfMem(dec, wrappingAdd(lagCdf, static_cast<uint32_t>(lo) * 2), static_cast<size_t>(rn)) + lo;
  }

  int contour = -1;
  for (int i = 0; i < 217; ++i)
    if (memU8(wrappingAdd(contourMap, static_cast<uint32_t>(i))) == lag + 1) {
      contour = i;
      break;
    }
  res.lag = lag;
  res.contour = contour;
  if (contour < 0 || contour >= numContours) return res;

  const uint32_t ctrBase = wrappingAdd(pcfg, wrappingMul(static_cast<uint32_t>(contour), 0x44u));
  const int baseLag = memI32(wrappingAdd(ctrBase, 0x1d38u));

  // The 64-symbol fine lag, unless the base lag is within [-1, 3) of the previous one.
  int curLag2 = baseLag;
  const bool readFine = !(st.prevLag >= 0 && baseLag - st.prevLag >= -1 && baseLag - st.prevLag < 3);
  int subfrW = 0;
  const auto write = [&](int v) {
    if (subfrW < 4) res.intLagQ6[static_cast<size_t>(subfrW)] = v;
    if (subfrW < 8) res.blockLags[static_cast<size_t>(subfrW)] = v;
  };
  if (readFine) {
    const int sym = dec.decode64FineSym();
    curLag2 = (baseLag << 6) + sym;
    st.prevFracLag = curLag2;
    st.prevLag = baseLag;
    const int segLen0 = memI32(wrappingAdd(ctrBase, 0x1d58u));
    for (int i = 0; i < segLen0; ++i, ++subfrW) write(curLag2);
    write(curLag2);  // trailing write, subfrW not advanced
  }

  // Fractional per-segment loop.
  const int cnt2 = memI32(wrappingAdd(ctrBase, 0x1d78u));
  const int segSel = avgGain >= 10007 ? (avgGain < 14085 ? 1 : 2) : 0;
  const uint32_t fracSegBase = wrappingAdd(fracBase, static_cast<uint32_t>(segSel) * 0x280);
  int l3 = st.prevFracLag, l2 = curLag2;
  res.numSeg = cnt2;
  for (int seg = readFine ? 1 : 0; seg < cnt2; ++seg) {
    const int segLag = memI32(wrappingAdd(wrappingAdd(ctrBase, 0x1d38u), static_cast<uint32_t>(seg) * 4));
    const int nl2 = ((l2 << 6) - l3) + ((segLag - l2) << 6);
    const uint32_t off = wrappingAdd(wrappingAdd(fracSegBase, static_cast<uint32_t>(nl2 * 2)), 0xfeu);
    const int sym = decodeCdfMem(dec, off, 65);
    l3 = sym + st.prevFracLag + nl2;
    if (seg < 8) res.sampleLagQ6[static_cast<size_t>(seg)] = l3;
    const int segLen = memI32(wrappingAdd(wrappingAdd(ctrBase, 0x1d58u), static_cast<uint32_t>(seg) * 4));
    for (int i = 0; i < segLen; ++i, ++subfrW) write(l3);
    l2 = segLag;
    st.prevFracLag = l3;
    st.prevLag = segLag;
  }
  res.numSubfr = subfrW;
  return res;
}

GainResult decodeGains(RangeDecoder& dec, int p3, std::array<int, 4> subfr) noexcept {
  const tables::Cc& cc = tables::cc();
  GainResult res;
  const int gainMain = dec.decodeCdf(cc.nrgresGain4);
  const int gainDelta = dec.decodeCdf(cc.nrgresShape4);
  constexpr int kCfgSel = 2;
  // sf + p3 * gainDelta runs past the visible 64-entry array into adjacent rodata, as the WASM does.
  const int off6 = p3 * gainDelta;
  const int base7 = gainMain * nrgStep(kCfgSel) - 0x154000;
  const int n = std::clamp(p3, 0, 4);
  for (int sf = 0; sf < n; ++sf) res.gainQ[static_cast<size_t>(sf)] = base7 + (gainRecon(p3 == 4, sf + off6) << 4);
  for (int sf = 0; sf < n; ++sf) {
    const int cnt = subfr[static_cast<size_t>(sf)];
    if (cnt <= 0) continue;
    const int bucket = cnt >= 30 ? 3 : (cnt & 0xffff) / 10;
    const int g = std::max((res.gainQ[static_cast<size_t>(sf)] + 8192) >> 14, -85);
    const int negPart = (g >> 31) & g;
    res.nrgRes[static_cast<size_t>(sf)] = dec.decodeCdf(fcbgOffset(kCfgSel, bucket, -negPart));
  }
  return res;
}

namespace {

constexpr float kResNrgBias = 3.1622776e-9f, kResNrgMinDb = -85.0f, kResNrgMaxDb = 0.0f;
constexpr int kNrgStepDbQ14 = 16686, kShapeCbN = 98;
constexpr int16_t kNrgresShapeCb4Q10[kShapeCbN * 4] = {
    -2515, -2238, 2632,  2121,  790,    3973,  -2872, -1891, -533,   2847,  1453,  -3767, -6174,  -402,   2668,  3908,
    -1623, -1458, 153,   2928,  -1254,  3197,  -476,  -1467, 1803,   -1086, 270,   -987,  1952,   -66,    -1257, -629,
    161,   19,    -85,   -96,   4833,   3147,  -105,  -7875, -1320,  1377,  -1156, 1099,  3398,   -2247,  1485,  -2637,
    -3031, 2756,  1841,  -1566, -1487,  2202,  -2668, 1954,  5518,   -5344, 522,   -696,  8400,   -3123,  -6235, 958,
    5152,  -2444, -2811, 102,   2513,   -82,   1181,  -3612, -561,   -197,  -1074, 1832,  -294,   -1250,  -1839, 3383,
    5126,  522,   -782,  -4866, -7760,  -5178, -1840, 14779, -1119,  6007,  -1489, -3399, -4567,  -2543,  1855,  5255,
    53,    -1626, 67,    1506,  -12256, -7706, -1982, 21943, 3549,   -969,  -1096, -1484, -10824, 2981,   2204,  5639,
    -229,  1106,  945,   -1821, -9237,  10157, 1616,  -2537, 4916,   -199,  -2177, -2540, 6673,   984,    -3355, -4302,
    -7130, -4677, 8925,  2882,  445,    2762,  -348,  -2859, -196,   -1859, 1761,  294,   2725,   -2093,  -966,  334,
    -3908, -308,  3675,  541,   735,    890,   -2516, 891,   504,    1631,  -1157, -977,  -17817, 2119,   7104,  8594,
    -2056, 1897,  -198,  356,   292,    -4544, -287,  4538,  -1455,  -304,  603,   1156,  -18259, -12643, 15247, 15655,
    4177,  1778,  -1815, -4140, 1425,   576,   -294,  -1707, -1301,  5132,  2838,  -6669, -4727,  -3148,  -905,  8781,
    -650,  152,   -4654, 5152,  13746,  2320,  -6259, -9807, -1356,  396,   3789,  -2829, 2337,   1947,   -29,   -4256,
    6033,  820,   -5730, -1123, -1795,  1091,  1080,  -377,  2208,   -1921, -3314, 3027,  9688,   5218,   -3754, -11152,
    3814,  -3941, -6183, 6310,  -1017,  -2391, 4393,  -984,  10944,  -1182, -5011, -4751, -4640,  7201,   -218,  -2343,
    -1278, 4720,  -4212, 770,   2777,   1333,  -5944, 1833,  -16066, 8107,  5165,  2795,  2530,   -5020,  6073,  -3582,
    -2111, -7534, 4575,  5070,  -8702,  -3762, 4050,  8414,  1335,   -997,  -1567, 1229,  9348,   1534,   -3959, -6922,
    2440,  1153,  -2175, -1418, -2715,  -4538, -4478, 11730, 569,    -885,  2032,  -1716, 3529,   -91,    -3218, -219,
    2157,  -4121, 191,   1772,  -2123,  -1968, -1355, 5446,  1475,   -354,  3651,  -4772, 1654,   -3521,  2726,  -859,
    2393,  6820,  -2958, -6255, -3861,  1365,  1177,  1319,  7614,   -1638, -2789, -3187, -3628,  -2635,  6902,  -639,
    1925,  2295,  -1451, -2769, -3683,  4517,  -981,  147,   -1260,  -529,  2339,  -550,  3013,   639,    -1050, -2602,
    3651,  1959,  -3218, -2391, 6267,   3124,  -2926, -6464, -8180,  3900,  4191,  89,    -3372,  -611,   1042,  2941,
    -2510, 856,   -925,  2579,  -11667, -8436, 10605, 9498,  6427,   -2733, 1887,  -5581, 1581,   -1722,  -328,  469,
    2011,  1989,  -3606, -394,  -1014,  2197,  -1200, 17,    1544,   -2555, 765,   247,   1188,   -183,   1966,  -2972,
    -6057, 3480,  -2284, 4860,  -25659, 8466,  8891,  8303,
};

}  // namespace

std::array<int, 4> nrgResDbqFromIndices(int frameQi, int shapeQi) noexcept {
  const int frameDbq = frameQi * kNrgStepDbQ14 + static_cast<int>(kResNrgMinDb) * (1 << 14);
  std::array<int, 4> out{};
  for (int sf = 0; sf < 4; ++sf) out[static_cast<size_t>(sf)] = frameDbq + kNrgresShapeCb4Q10[shapeQi * 4 + sf] * 16;
  return out;
}

NrgResQuant quantNrgRes4(const std::array<float, 4>& nrgres) noexcept {
  std::array<float, 4> db{};
  float frameDb = 0.0f;
  for (size_t i = 0; i < 4; ++i) {
    db[i] = rustMin(10.0f * m::log10f(nrgres[i] + kResNrgBias), kResNrgMaxDb);
    frameDb += db[i];
  }
  frameDb /= 4.0f;
  const float scQ14 = 1.0f / static_cast<float>(1 << 14);
  const int frameQi = rustCastI32(std::round((frameDb - kResNrgMinDb) / (scQ14 * static_cast<float>(kNrgStepDbQ14))));
  int frameDbqQ14 = frameQi * kNrgStepDbQ14;
  frameDbqQ14 += static_cast<int>(kResNrgMinDb) * (1 << 14);
  for (float& d : db) d -= static_cast<float>(frameDbqQ14) * scQ14;
  const float scQ10 = 1.0f / static_cast<float>(1 << 10);
  float bestRd = 1e30f;
  int qi = 0;
  for (int n = 0; n < kShapeCbN; ++n) {
    float rd = 0.0f;
    for (int i = 0; i < 4; ++i) {
      const float d = db[static_cast<size_t>(i)] - static_cast<float>(kNrgresShapeCb4Q10[n * 4 + i]) * scQ10;
      rd += d * d;
    }
    if (rd < bestRd) {
      qi = n;
      bestRd = rd;
    }
  }
  NrgResQuant q;
  q.frameQi = frameQi;
  q.shapeQi = qi;
  for (int i = 0; i < 4; ++i) q.dbqQ14[static_cast<size_t>(i)] = frameDbqQ14 + kNrgresShapeCb4Q10[qi * 4 + i] * 16;
  return q;
}

}  // namespace wa::voip::mlow
