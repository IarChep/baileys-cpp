#pragma once
// Ports of whatsapp-rust wacore/src/voip/mlow/{smpl_decode,smpl_pulse,smpl_pitch,smpl_gains,
// smpl_nrgres}.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT): the per-internal-frame
// parameter blocks (LSF, pulses, then pitch for voiced or gains for unvoiced frames).
#include <array>
#include <cstdint>

#include "voip/mlow/range_coder.h"

namespace wa::voip::mlow {

// Cross-internal-frame state. A stage-1 mismatch resets the pitch/LTP predictor to -1.
struct LsfState {
  int prevStage1 = 0;
  bool prevMatch = false, havePrev = false;
  int prevGainIdx = 0, prevFiltIdx = 0, prevLag = 0, prevFracLag = 0;
  float prevLagSamples = 0;            // encoder only: the pitch-search continuity bias
  int prevLagblk = 0, prevLagidx = 0;  // encoder only: smpl_encode_lags' predictor
};

// The encoder's mirror of decodeLsf's state update (smpl_advance_lsf_state).
void advanceLsfState(LsfState& st, int intf, int stage1) noexcept;

struct LsfIndices {
  int stage1 = 0, grid = 0;
  std::array<int, 16> stage2{};
  int extra = 0;
};
// config: 0/1; intf: internal frame 0..2; active: Toc::active.
LsfIndices decodeLsf(RangeDecoder& dec, LsfState& st, int config, int intf, bool active) noexcept;

inline constexpr int kMaxFrameLen = 320;
struct PulseResult {
  std::array<int32_t, kMaxFrameLen> pulses{};  // signed magnitude per sample position
  std::array<int, 4> subfr{};                  // pulses per subframe
};
// p2: frame samples (<= 320), p3: subframes, p4: regular flag, p6: config, s1: LSF stage 1.
PulseResult decodePulses(RangeDecoder& dec, int p2, int p3, int p4, int p6, int s1) noexcept;

struct PitchResult {
  std::array<int, 4> gainIdx{}, filtIdx{-1, -1, -1, -1};
  int lag = 0, contour = 0;
  std::array<int, 8> sampleLagQ6{};  // per segment, 1/64 sample
  int numSeg = 0;
  std::array<int, 4> intLagQ6{};   // per subframe
  std::array<int, 8> blockLags{};  // per 40-sample block
  int numSubfr = 0;
};
PitchResult decodePitch(RangeDecoder& dec, LsfState& st, int p2, int p3, int p6, std::array<int, 4> subfr) noexcept;

struct GainResult {
  std::array<int, 4> gainQ{};   // quantized log gain (the unvoiced nrgres_dbq_Q14)
  std::array<int, 4> nrgRes{};  // energy-residual symbol, subframes with pulses only
};
GainResult decodeGains(RangeDecoder& dec, int p3, std::array<int, 4> subfr) noexcept;

// Encoder: the residual-energy quantizer (num_subfr 4); dbqQ14 decodes back as GainResult::gainQ.
struct NrgResQuant {
  int frameQi = 0, shapeQi = 0;
  std::array<int, 4> dbqQ14{};
};
NrgResQuant quantNrgRes4(const std::array<float, 4>& nrgres) noexcept;
std::array<int, 4> nrgResDbqFromIndices(int frameQi, int shapeQi) noexcept;

}  // namespace wa::voip::mlow
