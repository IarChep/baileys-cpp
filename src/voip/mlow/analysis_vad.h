#pragma once
// Ports of whatsapp-rust wacore/src/voip/mlow/{smpl_vad,smpl_signal_mode}.rs @ 0d1373a8
// (João Lucas de Oliveira Lopes, MIT): the fixed-point SILK VAD with the per-packet DTX hangover,
// and the voiced/unvoiced classifier with the spectral harmonicity it shares with the pitch search.
#include <array>
#include <cstdint>
#include <span>

#include "voip/mlow/analysis_lpc.h"

namespace wa::voip::mlow {

class VadState {
 public:
  struct PacketResult {
    std::array<float, 3> vadResults{};  // speech-activity probability per internal frame
    bool codedAsActiveVoice = false;    // active or in the hangover: gates the two LSF symbols
    bool speechDetected = false;        // active before the hangover: the TOC's VAD bit
  };
  VadState() noexcept;
  // One 60 ms packet: three internal frames of framelen int16 samples.
  PacketResult processPacket(std::span<const int16_t> pcm, int framelen) noexcept;

 private:
  int32_t getSaQ8(const int32_t* in, int framelen);
  void getNoiseLevels(const std::array<int32_t, 4>& px);

  std::array<int32_t, 2> anaState_{}, anaState1_{}, anaState2_{};
  std::array<int32_t, 4> xnrgSubfr_{}, nl_{}, invNl_{}, noiseLevelBias_{};
  int32_t counter_ = 15, hpState_ = 0;
  int32_t noiseLvlUpdateSpeed_ = 0, nonBinariness_ = 0, highpassSharpness_ = 0;
  int32_t remainingDtxHangover_ = 60, hangoverMs_ = 60;
};

// The classifier's per-stream hysteresis and background tilt.
struct VuvMode {
  float nrgLoBgn = 0, nrgHiBgn = 0, voicingPrev = 0, lastLagPrev = 0;
};
// F2[i] * (i + 3), the first two bins zero.
PowerSpectrum buildF2w(const PowerSpectrum& f2) noexcept;
float harmStrengthAt(float avgLag, const PowerSpectrum& f2w) noexcept;
// voicing_strength: voiced when > 0 on an active-voice packet. lags: per 40-sample block.
float getSignalMode(float pitchcorr, std::span<const float> lags, float avgLag, float harmStrength,
                    const PowerSpectrum& f2, float spActProb, VuvMode& vuv, float bias = -0.13f) noexcept;

}  // namespace wa::voip::mlow
