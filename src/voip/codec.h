#pragma once
// The call's audio codec: MLow (src/voip/mlow) or standard Opus (libopus), 60 ms frames of
// 16 kHz mono. negotiate() picks what we send; InboundCodecProbe rescues what we receive when
// the peer speaks Opus over a call negotiated as MLow. Ports of whatsapp-rust
// wacore/src/voip/{codec_probe,opus_packet}.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include "voip/stanza.h"

namespace wa::voip {

inline constexpr int kAudioSampleRate = 16000;
inline constexpr size_t kAudioFrameSamples = 960;       // 60 ms, the RTP step of a WhatsApp call
inline constexpr size_t kMaxAudioPacketSamples = 1920;  // 120 ms, the ceiling of both formats
inline constexpr size_t kMaxAudioPayload = 1275;        // RFC 6716's packet ceiling (MLow: 513)

enum class AudioCodecPolicy { Auto, OpusOnly };
enum class AudioCodec { Mlow, Opus };

// The capability gate is mutual: MLow only when we allow it and the peer did not clear
// use_mlow_codec_v1. A peer that said nothing gets the default, MLow.
[[nodiscard]] AudioCodec negotiate(AudioCodecPolicy policy, CapabilityBit peerMlow) noexcept;

class AudioEncoder {
 public:
  virtual ~AudioEncoder() = default;
  // kAudioFrameSamples of PCM into out (>= kMaxAudioPayload): the payload size, 0 on a wrong
  // frame length or a codec failure (nothing to send).
  virtual size_t encode(std::span<const int16_t> pcm, std::span<uint8_t> out) noexcept = 0;
};

class AudioDecoder {
 public:
  virtual ~AudioDecoder() = default;
  // One payload into out (>= kMaxAudioPacketSamples): the sample count. An empty or
  // undecodable payload is a lost packet and is concealed.
  virtual size_t decode(std::span<const uint8_t> payload, std::span<int16_t> out) noexcept = 0;
  // MLow's redundancy payload type (121, "mlow-red-1") frames its packets differently.
  virtual void setRedundancy(bool /*on*/) noexcept {}
};

// nullptr for Opus in a build without libopus (BAILEYS_WITH_OPUS=OFF).
[[nodiscard]] std::unique_ptr<AudioEncoder> makeAudioEncoder(AudioCodec codec);
[[nodiscard]] std::unique_ptr<AudioDecoder> makeAudioDecoder(AudioCodec codec);

// --- RFC 6716 section 3.1 header read, no decoder ---

enum class OpusMode { Silk, Hybrid, Celt };
enum class OpusBandwidth { Narrow, Medium, Wide, SuperWide, Full };

struct OpusPacketShape {
  OpusMode mode;
  OpusBandwidth bandwidth;
  bool stereo;
  uint8_t frames;            // 1..48
  uint32_t frameDurationUs;  // of ONE frame; microseconds because CELT has 2.5 ms
  // Samples per channel at clockRate; nullopt when the clock cannot express the duration.
  [[nodiscard]] std::optional<uint32_t> totalSamples(uint32_t clockRate) const noexcept;
  bool operator==(const OpusPacketShape&) const = default;
};

// nullopt for anything not structurally valid: strictness keeps MLow bodies from reading as Opus.
[[nodiscard]] std::optional<OpusPacketShape> opusPacketShape(std::span<const uint8_t> payload) noexcept;

// Switches a call negotiated as MLow to Opus after 3 consecutive packets whose declared Opus
// duration equals both their RTP timestamp step and the negotiated step. Once per call.
class InboundCodecProbe {
 public:
  // frameSpan: the RTP timestamp difference to the previous packet of this stream, nullopt
  // when there is none (first packet, repeat, reorder); the probe then abstains.
  [[nodiscard]] std::optional<AudioCodec> observe(std::span<const uint8_t> payload, AudioCodec active,
                                                  std::optional<uint32_t> frameSpan, uint32_t clockRate,
                                                  uint32_t negotiatedStep) noexcept;
  // The SSRC changed: forget the streak, keep the decision.
  void streamRestarted() noexcept { agreeing_ = 0; }

 private:
  uint8_t agreeing_ = 0;
  bool decided_ = false;
};

}  // namespace wa::voip
