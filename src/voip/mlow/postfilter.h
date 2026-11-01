#pragma once
// Ports of whatsapp-rust wacore/src/voip/mlow/{smpl_harmcomb,smpl_harm_postfilter}.rs @ 0d1373a8
// (João Lucas de Oliveira Lopes, MIT): the HP pitch comb after LPC synthesis (per internal
// frame) and the harmonic postfilter over the whole packet (48 samples of group delay).
#include <array>
#include <span>

namespace wa::voip::mlow {

inline constexpr int kPostfFrameLen = 320;

struct HpPostfilterState {
  float stateLoEmph1 = 0, stateLoEmph2 = 0;
  std::array<float, 4> stateHp{};  // MA2 x[-1], x[-2], AR2 y[-1], y[-2]
  float lagOld = -1;               // < 0: fresh
  std::array<float, kPostfFrameLen> xOld{};
  std::array<float, 3> coefMa{}, coefAr{};
};
// lag: the frame's energy-weighted mean pitch lag, 0 for unvoiced. n <= 320.
void hpPostfilter(HpPostfilterState& st, std::span<const float> x, float lag, std::span<float> out) noexcept;

// The fixed-corner ARMA2 biquad (also the encoder's input high-pass).
void hpCoefs(float fcornerHz, std::array<float, 3>& coefMa, std::array<float, 3>& coefAr) noexcept;
void filtArma2(std::span<const float> in, const std::array<float, 3>& coefMa, const std::array<float, 3>& coefAr,
               std::array<float, 4>& state, std::span<float> out) noexcept;
// A 3-tap FIR with a carried 2-sample input history.
void pfFir3(std::span<const float> in, const std::array<float, 3>& coef, std::array<float, 2>& state,
            std::span<float> out) noexcept;

inline constexpr int kHarmFbDelay = 8, kHarmLagSubfrLen = 40, kTotPostfiltDelay = 48;
inline constexpr int kHarmStateCombLen = 320 + kPostfFrameLen * 6 + kHarmLagSubfrLen;

struct HarmPostfilterState {
  std::array<float, 2 * kHarmFbDelay> state1{};
  std::array<float, 2 * kHarmFbDelay + 1> lpcoefs{};
  std::array<float, kHarmStateCombLen> stateComb{};
  int prevLag = 0, prevDidFilter = 0;
};
struct HarmTuning {
  float feedback = 0.4f, strength = 0.713f;  // what ships (J#10726)
};
// In place over a packet: x.size() == lags.size() * 40 <= 1920.
void harmPostfilter(HarmPostfilterState& st, std::span<float> x, std::span<const float> lags, float normalizedBitrate,
                    HarmTuning tuning = {}) noexcept;

}  // namespace wa::voip::mlow
