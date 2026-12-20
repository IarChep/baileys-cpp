// Build tool: expands the seed ROMs into tables.inc (constant data for tables.cpp).
// Ports of whatsapp-rust wacore/src/voip/mlow/{smpl_lsf_seed,smpl_pitch_seed,
// smpl_cc_tables,smpl_mem}.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
// The float operation order is the Rust one: the output is bit-identical.
//   mlow_gen_tables <lsf_seed.bin> <pitch_seed.bin> <cc_seed.bin> <out.inc>
#include <zlib.h>

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <memory>
#include <numbers>
#include <string>
#include <type_traits>
#include <vector>

#include "voip/mlow/math.h"
#include "voip/mlow/range_coder.h"
#include "voip/mlow/tables.h"

namespace mlow = wa::voip::mlow;
using namespace wa::voip::mlow::tables;

namespace {

void need(bool ok, const char* what) {
  if (ok) return;
  std::fprintf(stderr, "mlow_gen_tables: %s\n", what);
  std::exit(1);
}

using Bytes = std::vector<uint8_t>;

Bytes inflateFile(const char* path) {
  std::ifstream in(path, std::ios::binary);
  need(in.good(), path);
  const Bytes z{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  Bytes out(1 << 20);
  uLongf n = out.size();
  need(uncompress(out.data(), &n, z.data(), z.size()) == Z_OK, "zlib inflate");
  out.resize(n);
  return out;
}

// The protobuf subset tables.proto uses: varints and length-delimited fields.
struct Proto {
  std::map<int, Bytes> bytes;
  std::map<int, uint64_t> ints;

  explicit Proto(const Bytes& b) {
    size_t i = 0;
    while (i < b.size()) {
      const uint64_t key = varint(b, i);
      const int field = static_cast<int>(key >> 3);
      if ((key & 7) == 0) {
        ints[field] = varint(b, i);
      } else {
        need((key & 7) == 2, "protobuf wire type");
        const uint64_t n = varint(b, i);
        need(n <= b.size() - i, "protobuf length");
        bytes[field].assign(b.begin() + static_cast<std::ptrdiff_t>(i), b.begin() + static_cast<std::ptrdiff_t>(i + n));
        i += n;
      }
    }
  }
  static uint64_t varint(const Bytes& b, size_t& i) {
    uint64_t v = 0;
    for (int s = 0;; s += 7) {
      need(i < b.size() && s < 64, "protobuf varint");
      const uint8_t x = b[i++];
      v |= static_cast<uint64_t>(x & 0x7f) << s;
      if (x < 0x80) return v;
    }
  }
  const Bytes& raw(int f, size_t len) const {
    const auto it = bytes.find(f);
    need(it != bytes.end() && it->second.size() == len, "seed field size");
    return it->second;
  }
  std::vector<uint64_t> packed(int f, size_t count) const {
    const Bytes& b = bytes.at(f);
    std::vector<uint64_t> out;
    for (size_t i = 0; i < b.size();) out.push_back(varint(b, i));
    need(out.size() == count, "packed field size");
    return out;
  }
  std::vector<int64_t> packedSint(int f, size_t count) const {
    std::vector<int64_t> out;
    for (const uint64_t z : packed(f, count))
      out.push_back(static_cast<int64_t>(z >> 1) ^ -static_cast<int64_t>(z & 1));
    return out;
  }
  std::vector<float> floats(int f, size_t count) const {
    const Bytes& b = raw(f, count * 4);
    std::vector<float> out(count);
    for (size_t i = 0; i < count; ++i)
      out[i] = std::bit_cast<float>(static_cast<uint32_t>(b[4 * i] | b[4 * i + 1] << 8 | b[4 * i + 2] << 16) |
                                    static_cast<uint32_t>(b[4 * i + 3]) << 24);
    return out;
  }
};

// dcmf_to_cmf: integer expansion of a delta CMF into a cumulative CDF one longer.
std::vector<uint16_t> dcmfToCmf(const uint8_t* dcmf, size_t len) {
  std::vector<uint16_t> cmf(len + 1);
  int64_t sum = 0;
  for (size_t n = 0; n < len; ++n) {
    const int32_t tmp = std::min((dcmf[n] + 1) * (dcmf[n] + 1), 65535);
    cmf[n + 1] = static_cast<uint16_t>(tmp);
    sum += tmp;
  }
  cmf[0] = 0;
  for (size_t n = 1; n <= len; ++n)
    cmf[n] = static_cast<uint16_t>(cmf[n - 1] + (cmf[n] * (32767 - static_cast<int64_t>(len))) / sum + 1);
  return cmf;
}

// cmf_to_bits: -log2f((cmf[i+1] - cmf[i]) / cmf[n-1]).
std::vector<float> cmfToBits(const uint16_t* cmf, size_t n) {
  const auto den = static_cast<float>(cmf[n - 1]);
  std::vector<float> bits;
  for (size_t i = 0; i + 1 < n; ++i) bits.push_back(-mlow::m::log2f(static_cast<float>(cmf[i + 1] - cmf[i]) / den));
  return bits;
}

// ---- LSF (smpl_lsf_seed.rs) ----

constexpr int kOrder = kLsfOrder, kCentroids = kLsfCentroids;
constexpr float kCbMin[2] = {-0.5873778f, -0.24721986f};
constexpr float kCbScale[2] = {1.3145164e-5f, 7.226229e-6f};
constexpr float kCinvMin[2] = {-3.5960955e-5f, -2.778548e-5f};
constexpr float kCinvScale[2] = {1.8589316e-9f, 1.2180106e-9f};
constexpr float kRotMin[2] = {-0.9124832f, -0.8455929f};
constexpr float kRotScale[2] = {0.006554049f, 0.0069253775f};
constexpr float kRotCondMin[2] = {-0.67291605f, -0.8248211f};
constexpr float kRotCondScale[2] = {0.0052386564f, 0.0064186584f};
constexpr float kSt2QlvlsMin = -0.45f, kSt2QlvlsScale = 0.0034478905f, kQstepCondMult = 0.9f;

using Mat = float[kOrder][kOrder];

void unpack8(const uint8_t* packed, float scale, float min, Mat& out) {
  for (int i = 0; i < kOrder; ++i)
    for (int j = 0; j < kOrder; ++j) out[i][j] = min + static_cast<float>(packed[i * kOrder + j]) * scale;
}

// y[i] = sum_j c[j][i] * x[j], seeded with j = 0.
void matrixMultTransp(const Mat& c, const float* x, float* y) {
  for (int i = 0; i < kOrder; ++i) y[i] = c[0][i] * x[0];
  for (int j = 1; j < kOrder; ++j)
    for (int i = 0; i < kOrder; ++i) y[i] += c[j][i] * x[j];
}

// Laroia inverse-gap weights, gaps floored at 1e-3; then we = rot / sqrt(w), wie = rot * sqrt(w).
void rotApplyWght(const Mat& rot, const float* lsf, Mat& we, Mat& wie) {
  constexpr float kMinDist = 1e-3f;
  float inv[kOrder + 1];
  inv[0] = 1.0f / std::fmax(lsf[0], kMinDist);
  for (int i = 1; i < kOrder; ++i) inv[i] = 1.0f / std::fmax(lsf[i] - lsf[i - 1], kMinDist);
  inv[kOrder] = 1.0f / std::fmax(std::numbers::pi_v<float> - lsf[kOrder - 1], kMinDist);
  float w[kOrder], wInv[kOrder];
  for (int i = 0; i < kOrder; ++i) w[i] = std::sqrt(inv[i] + inv[i + 1]);
  for (int i = 0; i < kOrder; ++i) wInv[i] = 1.0f / w[i];
  for (int i = 0; i < kOrder; ++i)
    for (int j = 0; j < kOrder; ++j) {
      we[i][j] = rot[i][j] * wInv[j];
      wie[j][i] = rot[i][j] * w[j];
    }
}

void buildLsf(const Proto& p, Lsf& t) {
  const Bytes& rot8 = p.raw(1, 2 * 16 * 16 * 16);
  const Bytes& rotCond8 = p.raw(2, 2 * 2 * 16 * 16);
  const Bytes& qlvls8 = p.raw(3, kLsfStage2Len);
  const Bytes& qlvlDcmfs = p.raw(4, kLsfStage2Len);
  const Bytes& minQi = p.raw(5, kLsfCoeffs);
  const Bytes& maxQi = p.raw(6, kLsfCoeffs);
  const auto cb16 = p.packed(7, 2 * 16 * 16);
  const auto cinv16 = p.packed(8, 2 * 136);
  const auto cmf = p.packed(9, 2 * 17);
  const auto cmfCond = p.packed(10, 2 * 18);
  const auto lsfSel = p.packed(11, 9);
  const auto lsfExtra = p.packed(12, 3);
  const auto mean = p.floats(13, 32);
  const auto minDist = p.floats(14, 34);
  const auto regCond = p.floats(15, 2);
  const auto qstep = p.floats(16, 4);

  for (int v = 0; v < 2; ++v) {
    for (int i = 0; i < 16; ++i) t.mean[v][i] = mean[static_cast<size_t>(v * 16 + i)];
    for (int i = 0; i < 17; ++i) t.minDist[v][i] = minDist[static_cast<size_t>(v * 17 + i)];
    for (int i = 0; i < 17; ++i) t.cmf[v][i] = static_cast<uint16_t>(cmf[static_cast<size_t>(v * 17 + i)]);
    for (int i = 0; i < 18; ++i) t.cmfCond[v][i] = static_cast<uint16_t>(cmfCond[static_cast<size_t>(v * 18 + i)]);
    t.regCond[v] = regCond[static_cast<size_t>(v)];
    for (int lr = 0; lr < 2; ++lr) t.qstep[v][lr] = qstep[static_cast<size_t>(v * 2 + lr)];
  }
  for (int i = 0; i < 9; ++i) t.lsfSel[i / 3][i % 3] = static_cast<uint16_t>(lsfSel[static_cast<size_t>(i)]);
  for (int i = 0; i < 3; ++i) t.lsfExtra[i] = static_cast<uint16_t>(lsfExtra[static_cast<size_t>(i)]);
  std::copy(minQi.begin(), minQi.end(), &t.minQi[0][0][0][0]);
  std::copy(maxQi.begin(), maxQi.end(), &t.maxQi[0][0][0][0]);

  // Stage 1.
  for (int v = 0; v < 2; ++v) {
    Mat& cInv = t.cInv[v];
    size_t at = static_cast<size_t>(v) * 136;
    for (int i = 0; i < kOrder; ++i)
      for (int j = 0; j <= i; ++j) {
        const float x = kCinvMin[v] + kCinvScale[v] * static_cast<float>(cinv16[at++]);
        cInv[i][j] = cInv[j][i] = x;
      }
    for (int c = 0; c < kCentroids; ++c) {
      float lsfCb[kOrder];
      for (int i = 0; i < kOrder; ++i) {
        lsfCb[i] = kCbMin[v] + static_cast<float>(cb16[static_cast<size_t>((v * 16 + c) * 16 + i)]) * kCbScale[v] +
                   t.mean[v][i];
        t.cbhalf[v][c][i] = lsfCb[i] * 0.5f;
      }
      matrixMultTransp(cInv, lsfCb, t.cbCinv[v][c]);
      Mat rot;
      unpack8(&rot8[static_cast<size_t>((v * 16 + c) * 256)], kRotScale[v], kRotMin[v], rot);
      rotApplyWght(rot, lsfCb, t.we[v][c], t.wie[v][c]);
    }
    for (int lr = 0; lr < 2; ++lr)
      unpack8(&rotCond8[static_cast<size_t>((v * 2 + lr) * 256)], kRotCondScale[v], kRotCondMin[v], t.rotcond[v][lr]);
    const auto bits = cmfToBits(t.cmf[v], 17);
    std::copy(bits.begin(), bits.end(), t.bits[v]);
    const auto bitsCond = cmfToBits(t.cmfCond[v], 18);
    std::copy(bitsCond.begin(), bitsCond.end(), t.bitsCond[v]);
  }

  // Stage 2: one walk over the flat ROMs.
  size_t q = 0, k = 0;
  for (int v = 0; v < 2; ++v)
    for (int lr = 0; lr < 2; ++lr)
      for (int c = 0; c <= kCentroids; ++c) {
        float step = t.qstep[v][lr];
        if (c == kCentroids) step *= kQstepCondMult;
        for (int i = 0; i < kOrder; ++i, ++k) {
          const int lo = t.minQi[v][lr][c][i], hi = t.maxQi[v][lr][c][i];
          const auto n = static_cast<size_t>(hi - lo + 1);
          need(hi >= lo && q + n <= kLsfStage2Len, "LSF stage 2 walk");
          t.numQlvls[v][lr][c][i] = static_cast<int32_t>(n);
          t.qoff[v][lr][c][i] = static_cast<uint16_t>(q);
          for (size_t lvl = 0; lvl < n; ++lvl)
            t.qlvls[q + lvl] = (kSt2QlvlsMin + kSt2QlvlsScale * static_cast<float>(qlvls8[q + lvl]) +
                                static_cast<float>(lvl) + static_cast<float>(lo)) *
                               step;
          const auto cdf = dcmfToCmf(&qlvlDcmfs[q], n);
          std::copy(cdf.begin(), cdf.end(), &t.stage2Cmf[q + k]);
          const auto bits = cmfToBits(cdf.data(), cdf.size());
          std::copy(bits.begin(), bits.end(), &t.numBits[q]);
          q += n;
        }
      }
  need(q == kLsfStage2Len, "LSF stage 2 length");
}

// ---- pitch (smpl_pitch_seed.rs) ----

uint32_t uniform(mlow::RangeDecoder& d, uint32_t n) {
  const uint32_t s = d.decode(n);
  d.update(s, s + 1, n);
  return s;
}

void buildPitch(const Proto& p, Pitch& t) {
  const Bytes& bitstream = p.bytes.at(1);
  need(bitstream.size() == 676, "pitch bitstream");
  mlow::RangeDecoder d(bitstream);
  for (int s = 0; s < kNumBlockSegs; ++s) {
    const uint32_t len = uniform(d, 6) + 1;
    t.segLen[s] = static_cast<uint8_t>(len);
    for (uint32_t b = 0; b < len; ++b) {
      t.segBlocks[s][b] = static_cast<uint8_t>(uniform(d, 9));
      t.segLens[s][b] = static_cast<uint8_t>(uniform(d, 4) + 1);
    }
  }
  need(d.err() == 0, "pitch bitstream decode");
  const Bytes& ix = p.raw(3, kNumBlockTracks * 2);
  std::copy(ix.begin(), ix.end(), &t.blocksegsIx[0][0]);
  for (int tr = 0; tr < kNumBlockTracks; ++tr) {
    const int s = t.blocksegsIx[tr][0];
    need(s < kNumBlockSegs, "pitch track segment");
    int at = 0;
    float meanblock = 0.0f, deltas = 0.0f;
    for (int b = 0; b < t.segLen[s]; ++b) {
      for (int l = 0; l < t.segLens[s][b]; ++l) {
        need(at < kPitchSubframes, "pitch track length");
        t.track[tr][at++] = t.segBlocks[s][b];
      }
      meanblock += static_cast<float>(t.segBlocks[s][b] * t.segLens[s][b]);
      if (b != 0) deltas += static_cast<float>(std::abs(t.segBlocks[s][b - 1] - t.segBlocks[s][b]));
    }
    meanblock /= static_cast<float>(kPitchSubframes);
    t.meanblock[tr] = meanblock;
    t.trackdeltas[tr] = deltas;
  }
  const Bytes& s2i = p.raw(2, kNumBlockSegs);
  std::copy(s2i.begin(), s2i.end(), t.blocksegs2idx);
  const Bytes& range = p.raw(4, kPitchNumBlocks * 2);
  std::copy(range.begin(), range.end(), &t.firstblockRange[0][0]);
  const auto idxCmf = dcmfToCmf(p.raw(5, kNumBlockSegs).data(), kNumBlockSegs);
  std::copy(idxCmf.begin(), idxCmf.end(), t.blocksegIdxCmf);
  const Bytes& lag = p.raw(6, 3 * 319);
  for (int r = 0; r < 3; ++r) {
    const auto cdf = dcmfToCmf(&lag[static_cast<size_t>(r) * 319], 319);
    std::copy(cdf.begin(), cdf.end(), t.deltaLagCmfs[r]);
  }
  const Bytes& tr = p.raw(7, kPitchNumBlocks * kPitchNumBlocks);
  for (int r = 0; r < kPitchNumBlocks; ++r) {
    const auto cdf = dcmfToCmf(&tr[static_cast<size_t>(r) * kPitchNumBlocks], kPitchNumBlocks);
    std::copy(cdf.begin(), cdf.end(), t.blockTransitionCmf[r]);
  }
}

// ---- heap window (smpl_mem.rs build_smpl_mem) ----

struct Region {
  uint32_t base;
  Bytes data;
};

std::vector<Region> buildMem(const Pitch& t) {
  constexpr uint32_t kPcfg = kGClk + 0x5704;
  constexpr uint32_t kContourMap = 0xe7c10, kLagCdf = 0xbaa7b0, kFracBase = 0xbaa9be, kDeltaCdf = 0xbab13e;
  constexpr uint32_t kUnused[3] = {0xe7d20, 0xe7ef0, 0xe8096};
  constexpr uint32_t kDeltaBounds = 0xe7ef0;
  const auto le32 = [](Bytes& b, uint32_t x) {
    for (int s = 0; s < 32; s += 8) b.push_back(static_cast<uint8_t>(x >> s));
  };
  const auto le16s = [](const uint16_t* v, size_t n) {
    Bytes b;
    for (size_t i = 0; i < n; ++i) b.insert(b.end(), {static_cast<uint8_t>(v[i]), static_cast<uint8_t>(v[i] >> 8)});
    return b;
  };
  std::vector<Region> out;
  Bytes r0;
  for (int s = 0; s < kNumBlockSegs; ++s) {
    for (int i = 0; i < 8; ++i) le32(r0, i < t.segLen[s] ? t.segBlocks[s][i] : 0);
    for (int i = 0; i < 8; ++i) le32(r0, i < t.segLen[s] ? t.segLens[s][i] : 0);
    le32(r0, t.segLen[s]);
  }
  le32(r0, kNumBlockTracks);
  for (const uint32_t h : {static_cast<uint32_t>(kNumBlockSegs), kContourMap, kLagCdf, kFracBase, kUnused[0],
                           kUnused[1], kUnused[2], kDeltaCdf})
    le32(r0, h);
  out.push_back({kPcfg + 0x1d38, r0});
  out.push_back({kLagCdf, le16s(t.blocksegIdxCmf, kNumBlockSegs + 1)});
  out.push_back({kFracBase, le16s(&t.deltaLagCmfs[0][0], 3 * 320)});
  out.push_back({kDeltaCdf, le16s(&t.blockTransitionCmf[0][0], kPitchNumBlocks * (kPitchNumBlocks + 1))});
  out.push_back({kContourMap, Bytes(t.blocksegs2idx, t.blocksegs2idx + kNumBlockSegs)});
  Bytes bounds(&t.firstblockRange[0][0], &t.firstblockRange[0][0] + kPitchNumBlocks * 2);
  bounds.insert(bounds.end(), {0, 0});
  out.push_back({kDeltaBounds, bounds});
  return out;
}

// ---- CC (smpl_cc_tables.rs) ----

int32_t smulbb(int32_t a, int32_t b) { return static_cast<int16_t>(a) * static_cast<int16_t>(b); }
int32_t smlawb(int32_t a, int32_t b, int32_t c) {
  return static_cast<int32_t>(a + ((static_cast<int64_t>(b) * static_cast<int16_t>(c)) >> 16));
}
int32_t lin2log(int32_t in) {
  const auto u = static_cast<uint32_t>(in);
  const int lz = std::countl_zero(u);
  const int frac = static_cast<int>(std::rotr(u, (24 - lz) & 31) & 0x7f);
  return smlawb(frac, frac * (128 - frac), 179) + ((31 - lz) << 7);
}
int32_t log2lin(int32_t inLog) {
  if (inLog < 0) return 0;
  if (inLog >= 3967) return INT32_MAX;
  int32_t out = 1 << (inLog >> 7);
  const int32_t frac = inLog & 0x7f;
  const int32_t inner = smlawb(frac, smulbb(frac, 128 - frac), -174);
  return inLog < 2048 ? out + ((out * inner) >> 7) : out + (out >> 7) * inner;
}
int32_t sigmQ15(int32_t in) {
  constexpr int32_t kSlope[6] = {237, 153, 73, 30, 12, 7};
  constexpr int32_t kPos[6] = {16384, 23955, 28861, 31213, 32178, 32548};
  constexpr int32_t kNeg[6] = {16384, 8812, 3906, 1554, 589, 219};
  if (in < 0) {
    in = -in;
    return in >= 6 * 32 ? 0 : kNeg[in >> 5] - smulbb(kSlope[in >> 5], in & 0x1f);
  }
  return in >= 6 * 32 ? 32767 : kPos[in >> 5] + smulbb(kSlope[in >> 5], in & 0x1f);
}

std::vector<uint16_t> pdfToCmf(const std::vector<int32_t>& pdf) {
  const auto n = static_cast<int64_t>(pdf.size());
  int64_t sum = 0;
  for (const int32_t x : pdf) sum += x;
  need(sum > 0, "pdf sum");
  std::vector<uint16_t> cmf(pdf.size() + 1);
  for (size_t i = 0; i < pdf.size(); ++i)
    cmf[i + 1] = static_cast<uint16_t>(cmf[i] + static_cast<int32_t>((pdf[i] * (32767 - n)) / sum + 1));
  return cmf;
}

int32_t stirling(int32_t n) {
  constexpr int32_t kLog2Exp1Q15 = 47274, kLog2TwoPiQ14 = 43442;
  if (n == 0) return 0;
  int32_t r = ((n << 1) + 1) * (lin2log(n) << 7);
  r -= kLog2Exp1Q15 * n;
  r += kLog2TwoPiQ14;
  return r + kLog2Exp1Q15 / (12 * n);
}

int32_t probSplitFast(int32_t k, int32_t n) {
  const int32_t tmp = stirling(n) - stirling(k) - stirling(n - k) - n * (1 << 15);
  if (tmp == 0) return 1 << 30;
  return (1 << 30) / log2lin((-tmp) >> 8);
}

std::vector<std::vector<uint16_t>> runlenTable(int32_t ms) {
  constexpr int64_t kOne = 1ll << 31;
  std::vector<std::vector<uint16_t>> cmfs;
  for (int32_t nump = 1; nump <= kMaxPulsesPerSf; ++nump) {
    int64_t plonger = kOne;
    std::vector<int32_t> p(static_cast<size_t>(ms));
    for (int32_t nums = 1; nums <= ms; ++nums) {
      const int64_t tmp = kOne - kOne / (ms - nums + 1);
      int64_t p1 = tmp;
      for (int32_t r = 0; r < nump - 1; ++r) p1 = (p1 * tmp) >> 31;
      p1 = std::min<int64_t>(kOne - p1, 2147376274);
      const int32_t logOut =
          nump > ms ? lin2log((nump << 10) / ms) - 10 * 128 : -(lin2log((ms << 10) / nump) - 10 * 128);
      const int32_t scale = 36000 - (((36000 - 26000) * sigmQ15((logOut >> 2) + 146)) >> 15);
      p1 = kOne - log2lin(((scale * (lin2log(static_cast<int32_t>(kOne - p1)) - 31 * 128)) >> 15) + 31 * 128);
      p1 = std::min<int64_t>(p1, 2147376274);
      p[static_cast<size_t>(nums - 1)] = static_cast<int32_t>((plonger * p1) >> 31);
      plonger = (plonger * (kOne - p1)) >> 31;
    }
    cmfs.push_back(pdfToCmf(p));
  }
  return cmfs;
}

// smpl_celp.rs SMPL_ACBGAINS_DCMF_LR and SMPL_CB_ACBGAINS_LR_Q14 (code constants, not seed).
constexpr uint8_t kAcbgainsDcmfLr[17 * 16] = {
    103, 70,  48,  3,   122, 135, 47,  192, 2,   255, 99,  96,  186, 194, 4,   28,  161, 90,  76,  3,   181, 60,  37,
    219, 2,   132, 81,  146, 255, 43,  3,   36,  114, 222, 55,  6,   203, 34,  42,  154, 6,   255, 33,  209, 225, 78,
    6,   45,  198, 161, 110, 8,   239, 26,  35,  162, 4,   117, 42,  214, 255, 33,  6,   72,  55,  255, 124, 55,  124,
    55,  55,  55,  55,  78,  55,  215, 111, 55,  55,  167, 154, 136, 77,  4,   220, 33,  38,  166, 2,   144, 50,  196,
    255, 43,  4,   41,  56,  21,  19,  3,   48,  255, 38,  220, 2,   225, 107, 31,  122, 227, 2,   11,  63,  38,  23,
    4,   77,  85,  58,  190, 4,   255, 53,  53,  145, 138, 4,   14,  95,  47,  33,  2,   110, 146, 53,  255, 2,   219,
    79,  73,  198, 122, 2,   15,  84,  255, 84,  84,  147, 84,  84,  84,  84,  120, 84,  120, 84,  84,  84,  84,  73,
    58,  25,  1,   95,  99,  52,  175, 1,   255, 48,  69,  151, 184, 1,   15,  105, 32,  43,  2,   84,  225, 34,  255,
    2,   156, 129, 49,  189, 124, 3,   19,  152, 230, 89,  6,   253, 28,  40,  153, 2,   195, 31,  255, 249, 58,  5,
    61,  138, 84,  54,  3,   173, 96,  45,  247, 2,   176, 83,  128, 255, 69,  2,   26,  22,  17,  8,   1,   23,  106,
    26,  88,  1,   182, 37,  18,  50,  255, 1,   6,   218, 174, 228, 65,  186, 65,  65,  92,  65,  65,  65,  255, 174,
    65,  65,  174, 117, 255, 101, 16,  180, 20,  33,  94,  10,  131, 20,  222, 143, 38,  15,  105};
constexpr int16_t kCbAcbgainsLrQ14[32] = {2812, 2484,  0,    0,    -362,  2465, -337, 703,  3033, 1474,  13536,
                                          220,  -2630, 9226, 6032, 3499,  -220, 441,  7661, 4243, 11521, 0,
                                          1430, 779,   4495, 2724, 15535, 343,  -779, 1559, 480,  481};

template <class T>
void put(T* dst, const std::vector<T>& src, size_t n) {
  need(src.size() == n, "table size");
  std::copy(src.begin(), src.end(), dst);
}

void buildCc(const Proto& p, Cc& t) {
  const auto cmfOf = [&](int f, size_t n) { return dcmfToCmf(p.raw(f, n).data(), n); };
  put(t.nrgresGain4, cmfOf(1, 84), 85);
  put(t.nrgresShape4, cmfOf(2, 98), 99);
  const Bytes& off = p.raw(3, 12 * 176);
  for (int r = 0; r < 12; ++r) put(t.fcbgOffset[r], dcmfToCmf(&off[static_cast<size_t>(r) * 176], 176), 177);
  const Bytes& hr = p.raw(4, 17 * 16);
  for (int r = 0; r < 17; ++r) {
    put(&t.acbgainsHr[r * 17], dcmfToCmf(&hr[static_cast<size_t>(r) * 16], 16), 17);
    put(&t.acbgainsLr[r * 17], dcmfToCmf(&kAcbgainsDcmfLr[r * 16], 16), 17);
  }
  put(t.fcbgainsV, cmfOf(5, 34), 35);
  put(t.fcbgainsVDelta, cmfOf(6, 67), 68);
  const auto cbHr = p.packedSint(7, 32);
  for (size_t i = 0; i < 32; ++i) t.acbgainsCbHrQ14[i] = static_cast<int16_t>(cbHr[i]);
  std::copy(std::begin(kCbAcbgainsLrQ14), std::end(kCbAcbgainsLrQ14), t.acbgainsCbLrQ14);
  t.gainReconBase = static_cast<uint32_t>(p.ints.at(8));
  const Bytes& recon = p.raw(9, kGainReconLen * 2);
  for (size_t i = 0; i < kGainReconLen; ++i)
    t.gainRecon[i] = static_cast<int16_t>(recon[2 * i] | recon[2 * i + 1] << 8);
  put(t.nPulsesBgn, cmfOf(10, 17), 18);
  put(t.nPulsesUv, cmfOf(11, 33), 34);
  put(t.nPulsesV, cmfOf(12, 33), 34);

  std::vector<uint16_t> split;
  for (int32_t n = 1; n <= kSplitTables; ++n) {
    t.splitOff[n - 1] = static_cast<uint32_t>(split.size());
    const int32_t minSplit = std::max(n - kMaxPulsesPerSf * 2, 0), maxSplit = n - minSplit;
    std::vector<int32_t> pdf;
    for (int32_t k = minSplit; k <= maxSplit; ++k) pdf.push_back(probSplitFast(k, n));
    const auto cmf = pdfToCmf(pdf);
    split.insert(split.end(), cmf.begin(), cmf.end());
  }
  t.splitOff[kSplitTables] = static_cast<uint32_t>(split.size());
  put(t.split, split, std::size(t.split));

  std::vector<uint16_t> runlen;
  for (int32_t oct = 1; oct <= kRunlenTables; ++oct) {
    t.runlenOff[oct - 1] = static_cast<uint32_t>(runlen.size());
    for (const auto& cmf : runlenTable(oct * 8)) runlen.insert(runlen.end(), cmf.begin(), cmf.end());
  }
  put(t.runlen, runlen, std::size(t.runlen));
}

// ---- output ----

std::string lit(float x) {
  need(std::isfinite(x), "non-finite table value");
  char b[48];
  std::snprintf(b, sizeof b, "%af", static_cast<double>(x));
  return b;
}
template <class T>
std::string lit(T x) {
  return std::to_string(+x);
}

// `.name = {flat values},`: brace elision fills any multi-dimensional array.
template <class T>
void field(std::string& out, const char* name, const T& a) {
  using E = std::remove_all_extents_t<T>;
  const auto* p = reinterpret_cast<const E*>(&a);
  out += "    .";
  out += name;
  out += " = {";
  for (size_t i = 0; i < sizeof(T) / sizeof(E); ++i) {
    out += lit(p[i]);
    out += i % 16 == 15 ? ",\n" : ",";
  }
  out += "},\n";
}

}  // namespace

#define F(obj, name) field(out, #name, obj.name)

int main(int argc, char** argv) {
  need(argc == 5, "usage: mlow_gen_tables <lsf_seed.bin> <pitch_seed.bin> <cc_seed.bin> <out.inc>");
  const auto lsf = std::make_unique<Lsf>();
  const auto pitch = std::make_unique<Pitch>();
  const auto cc = std::make_unique<Cc>();
  buildLsf(Proto(inflateFile(argv[1])), *lsf);
  buildPitch(Proto(inflateFile(argv[2])), *pitch);
  buildCc(Proto(inflateFile(argv[3])), *cc);
  const auto mem = buildMem(*pitch);

  std::string out = "// Generated by mlow_gen_tables from the seed ROMs: do not edit.\n";
  out += "constexpr Lsf kLsf = {\n";
  const Lsf& l = *lsf;
  F(l, cbhalf), F(l, cInv), F(l, bitsCond), F(l, rotcond), F(l, cbCinv), F(l, we), F(l, bits), F(l, wie);
  F(l, numQlvls), F(l, qoff), F(l, qlvls), F(l, numBits), F(l, stage2Cmf), F(l, minQi), F(l, maxQi), F(l, qstep);
  F(l, mean), F(l, regCond), F(l, minDist), F(l, cmf), F(l, cmfCond), F(l, lsfSel), F(l, lsfExtra);
  out += "};\nconstexpr Pitch kPitch = {\n";
  const Pitch& p = *pitch;
  F(p, segLen), F(p, segBlocks), F(p, segLens), F(p, track), F(p, meanblock), F(p, trackdeltas);
  F(p, blocksegs2idx), F(p, blocksegIdxCmf), F(p, deltaLagCmfs), F(p, blocksegsIx), F(p, firstblockRange);
  F(p, blockTransitionCmf);
  out += "};\nconstexpr Cc kCc = {\n";
  const Cc& c = *cc;
  F(c, nrgresGain4), F(c, nrgresShape4), F(c, fcbgOffset), F(c, acbgainsHr), F(c, acbgainsLr), F(c, fcbgainsV);
  F(c, fcbgainsVDelta), F(c, acbgainsCbHrQ14), F(c, acbgainsCbLrQ14), F(c, gainRecon), F(c, gainReconBase);
  F(c, nPulsesBgn), F(c, nPulsesUv), F(c, nPulsesV), F(c, split), F(c, splitOff), F(c, runlen), F(c, runlenOff);
  out += "};\n";
  std::string regions;
  for (size_t r = 0; r < mem.size(); ++r) {
    out += "constexpr uint8_t kMem" + std::to_string(r) + "[] = {";
    for (const uint8_t b : mem[r].data) out += std::to_string(b) + ",";
    out += "};\n";
    regions += "    {" + std::to_string(mem[r].base) + "u, kMem" + std::to_string(r) + "},\n";
  }
  out += "constexpr MemRegion kMem[] = {\n" + regions + "};\n";

  std::ofstream f(argv[4], std::ios::binary);
  f << out;
  need(f.good(), "write output");
}
