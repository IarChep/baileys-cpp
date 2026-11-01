#pragma once
// Port of whatsapp-rust wacore/src/voip/mlow/smpl_synth.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
// NLSF reconstruction and NLSF -> LPC (the decoder's), and the encoder's
// analysis-by-synthesis pass over one internal frame.
#include <array>
#include <cstdint>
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
float ltpFracGain(double normGain) noexcept;

// Encoder: one internal frame's synthesis (smpl_synth synth_internal_frame).
inline constexpr int kLtpHist = 728;
struct PitchSynth {
  bool voiced = false;
  std::array<double, 4> lagSubfr{};  // intLagQ6[sf] * 0.5 + 32
  double normGain = 0;
};
struct FrameSynth {
  struct ExcGain {
    float s0 = 0, s1 = 0;
  };
  std::array<float, kLpcOrder> lpcState{};
  std::array<float, kLtpHist + kIntfLen + 64> ltpHist{};
  ExcGain gst;
};
// Writes 320 samples into out and the frame's NLSF (the next prevNlsf) into nlsf.
void synthInternalFrame(FrameSynth& st, int stage1, int config, int grid, const std::array<int, 16>& stage2,
                        std::span<const float> prevNlsf, std::span<const int32_t, kIntfLen> pulses,
                        const std::array<int, 4>& gainQ, const PitchSynth& pitch, std::span<float, kIntfLen> out,
                        Nlsf& nlsf) noexcept;

}  // namespace wa::voip::mlow
