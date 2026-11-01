#pragma once
// Port of whatsapp-rust wacore/src/voip/mlow/smpl_pitch_enc.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
// The SILK-style multi-stage pitch estimator (HP, 2x decimation, block-track survivors, full and
// half-sample refinement with rate, previous-lag and harmonicity biases) and the voiced lag wire
// encode.
#include <array>
#include <cstdint>
#include <span>

#include "voip/mlow/analysis_lpc.h"
#include "voip/mlow/range_coder.h"

namespace wa::voip::mlow {

inline constexpr int kPitchSubframes = 8, kMaxLtpBufLen = 659;

struct PitchEstState {
  float prevLag = 0, prevPitchCorr = 0;
  int prevLagblk = -1, prevLagidx = -1;
  void resetCond() noexcept { prevLagblk = prevLagidx = -1; }
};

struct PitchEstimate {
  float pitchcorr = 0;
  std::array<float, kPitchSubframes> lags{};
  std::array<int, kPitchSubframes> laginds{};
  float avgLag = 0, harmStrength = 0;
  int blocksegIdx = 0;
};

// The search budget (survivors 24, not low complexity, high rate at complexity 8).
struct PitchSearch {
  int survivors = 24;
  bool lowComplexity = false, lowRate = false;
  float previousWeight = 0.7f, deltaWeight = 0.3f;
};

// ltpBuf: kMaxLtpBufLen perceptually weighted samples (the last 7 are lookahead); f2 the LPC power
// spectrum. Not active voice: the unvoiced defaults.
PitchEstimate estimatePitch(PitchEstState& st, std::span<const float, kMaxLtpBufLen> ltpBuf, const PowerSpectrum& f2,
                            bool codedAsActiveVoice, const PitchSearch& search = {}) noexcept;

// The contour selector and per-block lag indices onto the range stream (decodePitch's inverse).
void encodeLags(RangeEncoder& enc, int blocksegIdx, const std::array<int, kPitchSubframes>& laginds, int prevLagblk,
                int prevLagidx, int mode) noexcept;
// The lag predictor after a voiced encode: {last block of the contour, last lag index}.
std::pair<int, int> lagsPredictorAfter(int blocksegIdx, const std::array<int, kPitchSubframes>& laginds) noexcept;

}  // namespace wa::voip::mlow
