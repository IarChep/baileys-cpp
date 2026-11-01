#pragma once
// The codec's constant tables, expanded at build time from the seed ROMs in
// tables/ (gen_tables.cpp, a port of the Rust load-time builders) into constant
// data: nothing is computed, inflated or allocated at run time.
// Ports of whatsapp-rust wacore/src/voip/mlow/{smpl_lsf_seed,smpl_pitch_seed,
// smpl_cc_tables,smpl_mem}.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
// Jagged Rust tables (Vec<Vec<_>>) are flat arrays plus offsets here.
#include <cstdint>
#include <span>

namespace wa::voip::mlow::tables {

inline constexpr int kLsfOrder = 16, kLsfCentroids = 16;
inline constexpr int kLsfStage2Len = 9593;
inline constexpr int kLsfCoeffs = 2 * 2 * (kLsfCentroids + 1) * kLsfOrder;  // [voiced][lowRate][grid][coeff]

// smpl_lsf_seed: LsfCb (st1/st2), SmplTables and SmplSynthTables are all views of this.
// Index order everywhere: [voiced][lowRate][grid 0..16][coeff].
struct Lsf {
  // Stage 1, by voiced.
  float cbhalf[2][16][16];  // = SmplSynthTables.centroids
  float cInv[2][16][16];
  float bitsCond[2][17];
  float rotcond[2][2][16][16];  // [voiced][lowRate]; = grid16_matrices (row-major)
  float cbCinv[2][16][16];
  float we[2][16][16][16];  // = SmplSynthTables.matrices
  float bits[2][16];
  float wie[2][16][16][16];
  // Stage 2: coefficient k (flat over [voiced][lowRate][grid][coeff]) has numQlvls levels at
  // qlvls[qoff], their bit costs at numBits[qoff], and its CDF (numQlvls + 1 entries) at
  // stage2Cmf[qoff + k]. qlvls is also SmplSynthTables.valtables.
  int32_t numQlvls[2][2][17][16];
  uint16_t qoff[2][2][17][16];
  float qlvls[kLsfStage2Len];
  float numBits[kLsfStage2Len];
  uint16_t stage2Cmf[kLsfStage2Len + kLsfCoeffs];
  int8_t minQi[2][2][17][16], maxQi[2][2][17][16];
  float qstep[2][2];
  float mean[2][16];        // grid16_w[v] = mean[1 - v]
  float regCond[2];         // = grid16_alpha
  float minDist[2][17];     // min_spacing[v] = minDist[1 - v]
  uint16_t cmf[2][17];      // lsf_grid: match0 = cmf[0], match0_alt = cmf[1]
  uint16_t cmfCond[2][18];  // match1 = cmfCond[1], match1_alt = cmfCond[0]
  uint16_t lsfSel[3][3];
  uint16_t lsfExtra[3];

  [[nodiscard]] static constexpr int coeff(int v, int lr, int grid, int i) noexcept {
    return ((v * 2 + lr) * (kLsfCentroids + 1) + grid) * kLsfOrder + i;
  }
  [[nodiscard]] std::span<const float> levels(int v, int lr, int grid, int i) const noexcept {
    return {qlvls + qoff[v][lr][grid][i], static_cast<size_t>(numQlvls[v][lr][grid][i])};
  }
  [[nodiscard]] std::span<const float> levelBits(int v, int lr, int grid, int i) const noexcept {
    return {numBits + qoff[v][lr][grid][i], static_cast<size_t>(numQlvls[v][lr][grid][i])};
  }
  [[nodiscard]] std::span<const uint16_t> stage2(int v, int lr, int grid, int i) const noexcept {
    return {stage2Cmf + qoff[v][lr][grid][i] + coeff(v, lr, grid, i),
            static_cast<size_t>(numQlvls[v][lr][grid][i]) + 1};
  }
};

inline constexpr int kNumBlockSegs = 217, kNumBlockTracks = 187, kPitchNumBlocks = 9, kPitchSubframes = 8;

// smpl_pitch_seed / PitchTables. CDFs are u32 in Rust; every value fits u16.
struct Pitch {
  uint8_t segLen[kNumBlockSegs];  // BlockSeg.nblocks, 1..6
  uint8_t segBlocks[kNumBlockSegs][6];
  uint8_t segLens[kNumBlockSegs][6];
  uint8_t track[kNumBlockTracks][kPitchSubframes];  // BlockTrack
  float meanblock[kNumBlockTracks];
  float trackdeltas[kNumBlockTracks];
  uint8_t blocksegs2idx[kNumBlockSegs];
  uint16_t blocksegIdxCmf[kNumBlockSegs + 1];
  uint16_t deltaLagCmfs[3][320];
  uint8_t blocksegsIx[kNumBlockTracks][2];
  uint8_t firstblockRange[kPitchNumBlocks][2];
  uint16_t blockTransitionCmf[kPitchNumBlocks][kPitchNumBlocks + 1];
};

inline constexpr int kMaxPulsesPerSf = 40, kSplitTables = kMaxPulsesPerSf * 4 - 1, kRunlenTables = 20;
inline constexpr int kGainReconLen = 1808;

// smpl_cc_tables / CcTables.
struct Cc {
  uint16_t nrgresGain4[85];
  uint16_t nrgresShape4[99];
  uint16_t fcbgOffset[12][177];  // [tableIx * 4 + bucket]
  uint16_t acbgainsHr[17 * 17];
  uint16_t acbgainsLr[17 * 17];
  uint16_t fcbgainsV[35];
  uint16_t fcbgainsVDelta[68];
  int16_t acbgainsCbHrQ14[32];
  int16_t acbgainsCbLrQ14[32];
  int16_t gainRecon[kGainReconLen];
  uint32_t gainReconBase;
  uint16_t nPulsesBgn[18], nPulsesUv[34], nPulsesV[34];
  // split_cmfs[n - 1] for n pulses: split[splitOff[n - 1], splitOff[n]).
  uint16_t split[6718];
  uint32_t splitOff[kSplitTables + 1];
  // runlen bucket oct (1..20): 40 CDFs of oct * 8 + 1 entries from runlen[runlenOff[oct - 1]].
  uint16_t runlen[68000];
  uint32_t runlenOff[kRunlenTables];

  [[nodiscard]] std::span<const uint16_t> splitCmf(int total) const noexcept {
    if (total < 1 || total > kSplitTables) return {};
    return {split + splitOff[total - 1], splitOff[total] - splitOff[total - 1]};
  }
  // Empty out of range (where Rust panics): decodeCdf on it is an error, not a read.
  [[nodiscard]] std::span<const uint16_t> runlenCmf(int oct, int c) const noexcept {
    if (oct < 1 || oct > kRunlenTables || c < 1 || c > kMaxPulsesPerSf) return {};
    const auto len = static_cast<size_t>(oct * 8 + 1);
    return {runlen + runlenOff[oct - 1] + static_cast<size_t>(c - 1) * len, len};
  }
};

// smpl_mem: the WASM heap window the pitch contour decode (Group D) reads by
// absolute address. Byte-identical to the Rust build_smpl_mem regions.
inline constexpr uint32_t kGClk = 0xb9f9a8, kGPitch = 0xb9d378;
struct MemRegion {
  uint32_t base;
  std::span<const uint8_t> data;
};

const Lsf& lsf() noexcept;
const Pitch& pitch() noexcept;
const Cc& cc() noexcept;
std::span<const MemRegion> mem() noexcept;

}  // namespace wa::voip::mlow::tables
