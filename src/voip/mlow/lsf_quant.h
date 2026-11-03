#pragma once
// Port of whatsapp-rust wacore/src/voip/mlow/smpl_lsf_quant.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
// The encoder's LSF quantizer: a Mahalanobis shortlist of stage-1 centroids, then an RD beam over the
// stage-2 residuals with per-coefficient clamps.
#include <array>
#include <span>

#include "voip/mlow/synthesis.h"

namespace wa::voip::mlow {

struct LsfQuantResult {
  std::array<int, kLpcOrder + 1> qi{};  // qi[0] = grid (16: the conditional centroid), qi[1..] = stage2
  Nlsf qlsf{};                          // the NLSF the decoder rebuilds
};

// a: monic LPC; nlsf: a2nlsf16(a); surv: the beam width.
LsfQuantResult lsfQuant(const Lpc& a, const Nlsf& nlsf, int voiced, int lowRate, float rdWAdj, int surv) noexcept;
// Conditional on the previous frame's quantized NLSF.
LsfQuantResult lsfQuantCond(const Lpc& a, const Nlsf& nlsf, std::span<const float> lsfqPrev, int voiced, int lowRate,
                            float rdWAdj, int surv) noexcept;
// Laroia inverse-gap weights.
Nlsf lsfWeightsLaroia(const Nlsf& lsf) noexcept;

}  // namespace wa::voip::mlow
