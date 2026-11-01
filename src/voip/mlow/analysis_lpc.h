#pragma once
// Port of whatsapp-rust wacore/src/voip/mlow/smpl_lpc.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
// The encoder's LPC front end: window, FFT power spectrum, autocorrelation by cosine sums,
// Schur, rc2a, bandwidth expansion; silk_A2NLSF; per-subframe LPC interpolation.
#include <array>
#include <span>

#include "voip/mlow/synthesis.h"

namespace wa::voip::mlow {

inline constexpr int kLpcBufLen = 448, kLpcNfft = 512, kFLen = kLpcNfft / 2 + 1;

using LpcBuf = std::array<float, kLpcBufLen>;
using PowerSpectrum = std::array<float, kFLen>;

LpcBuf windowLpc20(const LpcBuf& in, bool useLongWin) noexcept;
// The post-BWE LPC A[0..16] (A[0] = 1) and the power spectrum F2 of a windowed buffer.
void lpcAnalyze(const LpcBuf& windowed, Lpc& a, PowerSpectrum& f2) noexcept;
// The same before bandwidth expansion (tests).
void lpcAnalyzeUnexpanded(const LpcBuf& windowed, Lpc& a, PowerSpectrum& f2) noexcept;
void bweExpand(Lpc& a, float bwe) noexcept;
// Autocorrelation -> monic LPC (Schur + rc2a), the solve lpcAnalyze runs.
Lpc lpcSolve(std::span<const double, kLpcOrder + 1> r) noexcept;
// The post-BWE A -> analysis NLSF (radians), through fixed-point silk_A2NLSF.
Nlsf a2nlsf16(const Lpc& a) noexcept;
// Per-subframe interpolated, stabilized LPC; ilsf gets the last subframe's NLSF.
std::array<Lpc, kNumSubfr> lpcInterpol(const Nlsf& lsf, std::span<const float> prevLsf, int interpolIdx,
                                       Nlsf& ilsf) noexcept;

}  // namespace wa::voip::mlow
