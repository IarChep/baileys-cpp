#pragma once
// Port of whatsapp-rust wacore/src/voip/mlow/smpl_perc.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
// The encoder's perceptual front end: a mixed-radix real FFT (512 and 576 = 2^6 * 3^2), the
// perceptual autocorrelation and LPC response, and the bitrate controller.
#include <array>
#include <cstdint>
#include <span>

namespace wa::voip::mlow {

// Real FFT of n = 512 or 576 samples in the ordered layout: f[0] DC, f[1] Nyquist, then
// [re, im] for bins 1..n/2-1. backward(forward(x)) = n * x. The twiddles are built once per n.
void rfftForward(std::span<const float> time, std::span<float> f) noexcept;
void rfftBackward(std::span<const float> f, std::span<float> time) noexcept;

inline constexpr int kPercwNfft = 576, kPercMaxLResp = 33, kPercRespLen = 32;
inline constexpr float kPercReg = 1e-3f;
inline constexpr float kPercEmphV[2] = {-0.72f, -0.77f}, kPercEmphUv[2] = {-0.55f, -0.6f};

struct PercModelState {
  std::array<float, kPercwNfft> buf{};
};
// The perceptual autocorrelation of the history advanced by one subframe; writes r[0..lenR).
void percModel(PercModelState& st, std::span<const float> xsubfr, int frameMs, bool isLastSubfr,
               std::span<float> r) noexcept;
// MA2 emphasis on r[1..], Levinson, rc2a: a[0..percRespLen).
void percAc2a(std::span<const float> r, float percEmph, int percRespLen, float reg, std::span<float> a) noexcept;

struct BitrateControllerInputs {
  int internalSampleRate = 16000, payloadSizeMs = 60, fecBitRate = 0, mainBitRate = 0, complexity = 8;
  int useFecRateCompensation = 0, useDtx = 0;
  float subFrameImportanceFactor = 1.0f;
};
class BitrateController {
 public:
  struct Out {
    std::array<int16_t, 2> maxPulsesPerSubfr{};  // [FEC, main]
    std::array<float, 2> subfrImportance{};
  };
  Out control(const BitrateControllerInputs& enc, int dtxSidFrame, int codedAsActiveVoice, float spActProb,
              float nonflatness, float voicingStrength, int voiced, float wnrg, float wnrgNext, int lowRate,
              int framelen, int subfrlen) noexcept;

 private:
  int prevVoiced_ = 0;
  float rateContWnrgSmth_ = 0;
  std::array<float, 2> rateContBitrateScale_{}, bitrateDeltaSmth_{}, rateContBitrate_{};
  std::array<float, 2> adjustmentFactor_{1.0f, 1.0f};
};

}  // namespace wa::voip::mlow
