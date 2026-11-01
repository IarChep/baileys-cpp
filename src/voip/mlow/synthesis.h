#pragma once
// Port of whatsapp-rust wacore/src/voip/mlow/smpl_synth.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
// NLSF reconstruction and NLSF -> LPC. synth_internal_frame is not ported: it fed only the Rust
// encoder's shadow synthesis, whose output nothing reads.
#include <array>
#include <span>

namespace wa::voip::mlow {

inline constexpr int kLpcOrder = 16, kSubfrLen = 80, kIntfLen = 320, kNumSubfr = 4;
using Nlsf = std::array<float, kLpcOrder>;
using Lpc = std::array<float, kLpcOrder + 1>;

// The order-16 NLSF (radians) from the LSF indices; prevNlsf is empty before the first frame.
Nlsf reconstructNlsf(int stage1, int config, int grid, const std::array<int, 16>& stage2,
                     std::span<const float> prevNlsf) noexcept;
// silk_NLSF2A: a[0] = 1.
Lpc nlsf2a(const Nlsf& nlsf) noexcept;

// Quantized log gain -> linear (the fast pow2 bit-cast).
double gainLin(int gainQ) noexcept;

}  // namespace wa::voip::mlow
