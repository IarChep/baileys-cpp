#pragma once
// Port of whatsapp-rust wacore/src/voip/mlow/decoder.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
// The MLow decoder: SplitRed strip -> multiframe / TOC routing -> chained 20 ms internal
// frames -> 16 kHz PCM in [-1, 1]. Malformed input is concealed, never undefined.
#include <cstddef>
#include <cstdint>
#include <span>

#include "voip/mlow/excitation.h"
#include "voip/mlow/params_codec.h"
#include "voip/mlow/postfilter.h"

namespace wa::voip::mlow {

inline constexpr int kSampleRate = 16000, kFrameSamples = 960;  // 60 ms
inline constexpr size_t kMaxPacketSamples = 1920;               // 120 ms, the format's ceiling

// What one decode() did; counts, since a packet chains frames and an envelope chains packets.
struct FrameReport {
  uint8_t decoded = 0;        // frames that produced coded audio
  uint8_t concealed = 0;      // empty, unwrappable or overrunning frames
  uint8_t offPoint = 0;       // outside 16 kHz / low_rate 0 / 20-120 ms, or a standard-Opus escape
  uint8_t inactiveOrSid = 0;  // comfort noise
  bool operator==(const FrameReport&) const = default;
};

class Decoder {
 public:
  Decoder() noexcept = default;
  // The negotiated RED level: > 0 means every payload is SplitRed-wrapped.
  void setRedundancy(int n) noexcept { redundancy_ = n; }
  // Clears the cross-frame state (a stream discontinuity).
  void reset() noexcept;
  // Writes the packet's samples into out (capacity >= kMaxPacketSamples, else nothing is
  // decoded and 0 returned): its declared duration, or 960 for a lost/unwrappable one.
  size_t decode(std::span<const uint8_t> payload, std::span<float> out) noexcept;
  FrameReport takeFrameReport() noexcept;
  // Samples the last packet declared (sizes a jitter cushion); starts at 960.
  [[nodiscard]] size_t lastPacketSamps() const noexcept { return lastPacketSamps_; }
  // Diagnostics: the range decoder flagged a degenerate table; frames dropped off point.
  [[nodiscard]] bool hadError() const noexcept { return hadError_; }
  [[nodiscard]] uint32_t droppedUnsupported() const noexcept { return droppedUnsupported_; }

 private:
  // What an active decode advances before its overrun is detectable: restored on concealment.
  struct State {
    LsfState lstate;
    Nlsf prevNlsf{};
    bool havePrevNlsf = false;
    CelpDecState celp;
  };

  size_t decodeInner(std::span<const uint8_t> payload, std::span<float> out);
  size_t decodeMultiframe(std::span<const uint8_t> payload, std::span<float> out);
  size_t decodeFrame(std::span<const uint8_t> frame, std::span<float> out);
  size_t decodeActiveFrame(std::span<const uint8_t> frame, int frames, bool active, std::span<float> out);
  size_t silence(std::span<float> out, size_t n);

  State state_;
  State backup_;
  HarmPostfilterState harm_;  // runs after the endpoint check: a concealed packet never advanced it
  int redundancy_ = 0;
  bool hadError_ = false;
  uint32_t droppedUnsupported_ = 0, malformed_ = 0;
  FrameReport report_;
  size_t lastPacketSamps_ = kFrameSamples;
};

}  // namespace wa::voip::mlow
