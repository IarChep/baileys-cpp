#pragma once
// Port of whatsapp-rust wacore/src/voip/mlow/smpl_celp.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
// The CELP excitation encoder, per subframe: the perceptually weighted impulse response, the
// adaptive codebook for voiced frames, the fixed-codebook pulse search (greedy, or a
// delayed-decision beam) and RD quantization of both gains.
#include <array>
#include <cstdint>
#include <span>

namespace wa::voip::mlow {

inline constexpr int kCelpMaxSfLen = 160, kCelpMaxLResp = 33, kMaxPulsesPerSf = 40, kCelpMaxNumSurv = 8;
inline constexpr int kCelpRateFec = 0, kCelpRateMain = 1;

struct CelpSubframeOut {
  std::array<std::array<int16_t, kMaxPulsesPerSf>, 2> pulses{};  // ±(1 + position), n_pulses of them
  std::array<int16_t, 2> nPulses{}, acbIdx{}, gainIdx{};
  std::array<float, kCelpMaxSfLen> excLpc{};  // fcbSubfrLen samples
};

class CelpEncoder {
 public:
  CelpEncoder(bool lowRate, int percRespLen, int fcbSubfrLen, int subfrPerPacket) noexcept;

  // lags: per 40-sample block (voiced when lags[1] > 0); surv: survivors per pulse.
  CelpSubframeOut encodeSubframe(std::span<const float> resLpc, const std::array<float, 17>& predcoef,
                                 std::span<const float> percWghtResp, std::span<const float> lags,
                                 std::array<float, 2> subfrImportance, std::array<int16_t, 2> fcbPulsesMax,
                                 std::span<const int16_t> surv) noexcept;
  [[nodiscard]] float fcbgain() const noexcept { return fcbgain_; }
  // Test hook: the adaptive-codebook history.
  std::span<float> acbState() noexcept { return acbState_; }

 private:
  struct Fcb {
    float wnrg = 0;
    int nPulses = 0, posNew = 0;
    float signNew = 0;
    uint64_t sgntr = 0;
    int stateIdx = 0;
  };
  struct FcbState {
    std::array<int32_t, kCelpMaxSfLen> pulsePositions{};
    std::array<float, kCelpMaxSfLen> pulseSigns{}, num{}, den{};
  };
  struct Beam {
    // Ping-pong read/write states; an index, not pointers, so a copied encoder stays valid.
    std::array<std::array<FcbState, kCelpMaxNumSurv>, 2> states;
    int readIdx = 0;
    FcbState* read() { return states[static_cast<size_t>(readIdx)].data(); }
    FcbState* write() { return states[static_cast<size_t>(1 - readIdx)].data(); }
    std::array<Fcb, kCelpMaxNumSurv> fcbs{};
    int fcbsSize = 0;
    std::array<Fcb, kCelpMaxNumSurv * kCelpMaxNumSurv> cands{};
    int candsSize = 0;
    std::array<uint64_t, kCelpMaxNumSurv * kCelpMaxNumSurv> unique{};
    int uniqueSize = 0;
    std::array<float, kCelpMaxSfLen> q{}, ddDen{}, dNew{};
    void swap() { readIdx = 1 - readIdx; }
  };
  struct Out4 {
    std::array<std::array<int16_t, kMaxPulsesPerSf>, 2>& pulses;
    std::array<int16_t, 2>& nPulses;
    std::array<float, 2>&wnrg, &gainFromSearch, &fcbWnrg;
  };

  void percFiltMa(const float* x, int xBase, int n, const float* coef, int coefLen, float* y) const;
  void fcbSearch(const float* d, const std::array<float, 2>& wnrgPerPulse, const std::array<int16_t, 2>& maxPulses,
                 Out4 out);
  void fcbSearchDeldec(const float* d, float pitchSharp, int lag, const std::array<float, 2>& wnrgPerPulse,
                       const std::array<int16_t, 2>& maxPulses, std::span<const int16_t> surv, Out4 out);
  void addPulse(int fcbIdx, const float* dAbs, const float* dSign, int numsurv, int idx, int lag, float pitchSharp);
  struct Acbg {
    float werrIn = 0;
    std::array<float, 4> phiAcb{};
    std::array<float, 2> dAcbLpc{};
    std::array<float, 2 * kCelpMaxSfLen> acbBasisPhi{};
  };
  int calcAcbGain(int lResp, const float* acbBasis, const float* dLpc, Acbg& acbg, float* dLtp) const;
  float calcGainsV(float fcbWnrg, float gainFromSearch, const float* excFcb, const float* dLpc, const Acbg& acbg, int r,
                   std::array<int16_t, 2>& acbIdx, std::array<int16_t, 2>& fcbIdx) const;

  std::array<float, kCelpMaxSfLen + 16> stateWght_{};  // 16 samples of history first
  std::array<float, 16> stateErrLpcSyn_{};
  std::array<float, kCelpMaxLResp> hanningWin_{};
  std::array<uint64_t, kCelpMaxSfLen> sgntrs_{};
  std::array<float, 320 + kCelpMaxSfLen + 8> acbState_{};
  int acbStateLen_;
  std::array<int, 2> prevAcbIdx_{-1, -1}, prevFcbIdx_{-1, -1};
  int subfrCnt_ = 0, subfrPerPacket_;
  int fcbSubfrLen_, percRespLen_;
  bool lowRate_, ignoreZir_ = false, useMa9_;
  float fcbgain_ = 0;
  std::array<float, kCelpMaxSfLen + 16> impLpcBuf_{};  // logical start at 16
  std::array<float, kCelpMaxSfLen> phi_{};
  std::array<float, 2 * kCelpMaxSfLen> phiFlip_{};
  Beam beam_;
};

// Spread totSurv survivors over maxPulses pulses (smpl_distribute_fcb_surv).
void distributeFcbSurv(std::span<int16_t> numsurv, int maxPulses, int totSurv) noexcept;
// The best k indices, descending, lowest index first among equals; zeros past the candidates.
void celpGetMaxiK(const float* x, int32_t* idx, int xLen, int k) noexcept;

}  // namespace wa::voip::mlow
