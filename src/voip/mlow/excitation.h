#pragma once
// Ports of whatsapp-rust wacore/src/voip/mlow/{smpl_gennoise,smpl_celpdec}.rs @ 0d1373a8
// (João Lucas de Oliveira Lopes, MIT): the decoder's per-subframe excitation (FCB pulses x
// gain, the voiced adaptive codebook, the shaped residual noise) and LPC synthesis.
#include <array>
#include <cstdint>
#include <span>

#include "voip/mlow/postfilter.h"
#include "voip/mlow/synthesis.h"

namespace wa::voip::mlow {

inline constexpr int kNoiseMaxSfLen = 160;

struct NoiseGenerator {
  float envSmth = 0, envLast = 0;
  std::array<float, 2> outStateUv{}, outStateV{};
  std::array<float, 3> corrSmth{};
  std::array<float, 2> shapeState{};
  bool prevVoiced = false;
  int sinceUnvoiced = 0;
  int32_t randSeed = 0;
};

// smpl_celp_gen_noise: the shaped residual noise for one subframe of l samples (<= 160).
// fcbgainsUv: the 91-entry unvoiced FCB gain table.
void genNoise(NoiseGenerator& ng, std::span<const float> excLpc, int l, bool voiced, int numPulses, float nrgres,
              int fcbgIdx, std::span<const float> lsf, float normalizedBitrate, std::span<const float> fcbgainsUv,
              std::span<float, kNoiseMaxSfLen> noise) noexcept;
float normalizedBitrate(int numPulses, int frameLength16) noexcept;
float decodeResNrg(int nrgresFrameDbqQ14, int fcbSubfrLen) noexcept;

struct FcbGains {
  std::array<float, 91> uv{};
  std::array<float, 34> v{};
};
const FcbGains& fcbGains() noexcept;

struct CelpDecParams {
  bool voiced = false;
  std::array<int, 4> sfPulses{}, fcbgIdx{}, nrgresDbqQ14{}, acbgIdx{};
  std::array<float, 8> blockLags{};  // per 40-sample block, 0 when unvoiced
  int totalPulses = 0;
};

class CelpDecState {
 public:
  static constexpr int kAcbStateLen = kSubfrLen + 2 * 320 + 8;
  // One 20 ms internal frame into 320 samples in [-1, 1], HP-postfiltered.
  void synthFrame(const Nlsf& nlsf, int lsfInterpolIdx, std::span<const int32_t, kIntfLen> pulses,
                  const CelpDecParams& params, bool lowRate, int frameLength16,
                  std::span<float, kIntfLen> out) noexcept;
  // Test hook: the pre-noise excitation of the last frame (exc_pre in the Rust tests).
  [[nodiscard]] const std::array<float, kIntfLen>& excPre() const noexcept { return excPre_; }

 private:
  NoiseGenerator noise_;
  std::array<float, kAcbStateLen> acbState_{};
  std::array<float, kLpcOrder> lpcSynthMem_{};
  Nlsf lsfPrev_{};
  float prevNrgres_ = 0;
  HpPostfilterState hp_;
  std::array<float, kIntfLen> excPre_{};
};

}  // namespace wa::voip::mlow
