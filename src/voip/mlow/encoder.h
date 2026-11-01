#pragma once
// Ports of whatsapp-rust wacore/src/voip/mlow/{analysis,encode,params}.rs @ 0d1373a8
// (João Lucas de Oliveira Lopes, MIT). The MLow encoder: 60 ms of 16 kHz mono PCM into one
// config-0 packet (TOC 0x50 speech, 0x12 DTX hangover, 0x10 background noise coded inactive).
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>

#include "voip/mlow/analysis_perc.h"
#include "voip/mlow/analysis_pitch.h"
#include "voip/mlow/analysis_vad.h"
#include "voip/mlow/celp_search.h"
#include "voip/mlow/decoder.h"

namespace wa::voip::mlow {

inline constexpr size_t kMaxPacketBytes = 1 + 512;

enum class Error {
  FrameLength,     // not 960 samples
  BufferOverflow,  // the range coder's 512 bytes ran out
  OutputTooSmall,  // out has less than kMaxPacketBytes
};
template <class T>
using Result = std::expected<T, Error>;

class Encoder {
 public:
  Encoder() noexcept;
  // A stream discontinuity: back to a fresh encoder.
  void reset() noexcept;
  // One frame into one packet in out (capacity >= kMaxPacketBytes); the packet's size. Samples are
  // clamped to [-1, 1], NaN taken as 0.
  Result<size_t> encode(std::span<const float> pcm, std::span<uint8_t> out) noexcept;
  // s16 PCM, normalized as x / 32768; the VAD reads the samples as given.
  Result<size_t> encode(std::span<const int16_t> pcm, std::span<uint8_t> out) noexcept;

  struct Analysis;  // the per-frame parameters (encoder.cpp)

 private:
  Result<size_t> encodeClean(std::span<const int16_t> vadPcm, std::span<uint8_t> out) noexcept;
  void analyze(std::span<const int16_t> vadPcm, Analysis& fp) noexcept;

  // Cross-frame analysis state (what SmplEncoderState carries).
  std::array<float, kFrameSamples> clean_{};
  std::array<int16_t, kFrameSamples> vadPcm_{};
  std::array<double, 48> hist_{};     // SMPL_ORDER + 32 int16-scaled HP samples
  std::array<float, 144> lpcHist_{};  // the LPC window's HP history
  std::array<float, 4> hpState_{};    // the 35 Hz input high-pass
  std::array<float, 3> hpMa_{}, hpAr_{};
  CelpEncoder celp_;
  PercModelState perc_;
  std::array<float, kPercMaxLResp> percPrev_{};
  BitrateController bitrate_;
  Nlsf prevLsfq_{};
  bool prevVoiced_ = false;
  VadState vad_;
  VuvMode vuv_;
  std::array<float, 320> hpPitchHist_{};
  std::array<float, kMaxLtpBufLen> ltpBuf_{};
  PitchEstState pitchEst_;
};

}  // namespace wa::voip::mlow
