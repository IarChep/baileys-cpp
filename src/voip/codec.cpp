#include "voip/codec.h"

#include <array>
#include "voip/mlow/encoder.h"
#if BAILEYS_HAS_OPUS
#include <opus.h>
#endif

namespace wa::voip {

AudioCodec negotiate(AudioCodecPolicy policy, CapabilityBit peerMlow) noexcept {
  return policy == AudioCodecPolicy::Auto && peerMlow != CapabilityBit::Clear ? AudioCodec::Mlow : AudioCodec::Opus;
}

namespace {

class MlowEncoder final : public AudioEncoder {
 public:
  size_t encode(std::span<const int16_t> pcm, std::span<uint8_t> out) noexcept override {
    return enc_.encode(pcm, out).value_or(0);
  }

 private:
  mlow::Encoder enc_;
};

class MlowDecoder final : public AudioDecoder {
 public:
  size_t decode(std::span<const uint8_t> payload, std::span<int16_t> out) noexcept override {
    if (out.size() < kMaxAudioPacketSamples) return 0;
    size_t n = dec_.decode(payload, pcm_);
    // whatsapp-rust engine.rs: (s * 32767.0).clamp(-32768.0, 32767.0) as i16 (NaN -> 0).
    for (size_t i = 0; i < n; ++i) {
      float s = pcm_[i] * 32767.0f;
      out[i] = s != s ? 0 : static_cast<int16_t>(s < -32768.0f ? -32768.0f : s > 32767.0f ? 32767.0f : s);
    }
    return n;
  }

 private:
  void setRedundancy(bool on) noexcept override { dec_.setRedundancy(on ? 1 : 0); }
  mlow::Decoder dec_;
  std::array<float, mlow::kMaxPacketSamples> pcm_{};
};

#if BAILEYS_HAS_OPUS
// whatsapp-rust src/voip/audio.rs WaOpusEncoder::new: VOIP, 24 kb/s, complexity 5, DTX.
class OpusEncoderImpl final : public AudioEncoder {
 public:
  OpusEncoderImpl() {
    int err = 0;
    enc_ = opus_encoder_create(kAudioSampleRate, 1, OPUS_APPLICATION_VOIP, &err);
    if (!enc_) return;
    opus_encoder_ctl(enc_, OPUS_SET_BITRATE(24000));
    opus_encoder_ctl(enc_, OPUS_SET_COMPLEXITY(5));
    opus_encoder_ctl(enc_, OPUS_SET_DTX(1));
  }
  ~OpusEncoderImpl() override { opus_encoder_destroy(enc_); }
  OpusEncoderImpl(const OpusEncoderImpl&) = delete;
  OpusEncoderImpl& operator=(const OpusEncoderImpl&) = delete;

  size_t encode(std::span<const int16_t> pcm, std::span<uint8_t> out) noexcept override {
    if (!enc_ || pcm.size() != kAudioFrameSamples || out.size() < kMaxAudioPayload) return 0;
    int n = opus_encode(enc_, pcm.data(), int(kAudioFrameSamples), out.data(), int(kMaxAudioPayload));
    return n > 0 ? size_t(n) : 0;
  }

 private:
  OpusEncoder* enc_ = nullptr;
};

class OpusDecoderImpl final : public AudioDecoder {
 public:
  OpusDecoderImpl() {
    int err = 0;
    dec_ = opus_decoder_create(kAudioSampleRate, 1, &err);
  }
  ~OpusDecoderImpl() override { opus_decoder_destroy(dec_); }
  OpusDecoderImpl(const OpusDecoderImpl&) = delete;
  OpusDecoderImpl& operator=(const OpusDecoderImpl&) = delete;

  size_t decode(std::span<const uint8_t> payload, std::span<int16_t> out) noexcept override {
    if (!dec_ || out.size() < kMaxAudioPacketSamples) return 0;
    int n = payload.empty() ? -1
                            : opus_decode(dec_, payload.data(), opus_int32(payload.size()), out.data(),
                                          int(kMaxAudioPacketSamples), 0);
    if (n < 0) n = opus_decode(dec_, nullptr, 0, out.data(), int(kAudioFrameSamples), 0);  // PLC
    return n > 0 ? size_t(n) : 0;
  }

 private:
  OpusDecoder* dec_ = nullptr;
};
#endif

}  // namespace

std::unique_ptr<AudioEncoder> makeAudioEncoder(AudioCodec codec) {
  if (codec == AudioCodec::Mlow) return std::make_unique<MlowEncoder>();
#if BAILEYS_HAS_OPUS
  return std::make_unique<OpusEncoderImpl>();
#else
  return nullptr;
#endif
}

std::unique_ptr<AudioDecoder> makeAudioDecoder(AudioCodec codec) {
  if (codec == AudioCodec::Mlow) return std::make_unique<MlowDecoder>();
#if BAILEYS_HAS_OPUS
  return std::make_unique<OpusDecoderImpl>();
#else
  return nullptr;
#endif
}

// --- opus_packet.rs ---

namespace {

constexpr uint8_t kMaxFrames = 48;
constexpr uint32_t kMaxPacketDurationUs = 120000;

struct Config {
  OpusMode mode;
  OpusBandwidth bandwidth;
  uint32_t frameDurationUs;
};

// RFC 6716 table 2.
constexpr Config decodeConfig(uint8_t config) {
  constexpr uint32_t silk[4] = {10000, 20000, 40000, 60000}, celt[4] = {2500, 5000, 10000, 20000};
  const int low = config & 3;
  const uint32_t hybrid = config & 1 ? 20000 : 10000;
  using enum OpusBandwidth;
  if (config < 4) return {OpusMode::Silk, Narrow, silk[low]};
  if (config < 8) return {OpusMode::Silk, Medium, silk[low]};
  if (config < 12) return {OpusMode::Silk, Wide, silk[low]};
  if (config < 14) return {OpusMode::Hybrid, SuperWide, hybrid};
  if (config < 16) return {OpusMode::Hybrid, Full, hybrid};
  if (config < 20) return {OpusMode::Celt, Narrow, celt[low]};
  if (config < 24) return {OpusMode::Celt, Wide, celt[low]};
  if (config < 28) return {OpusMode::Celt, SuperWide, celt[low]};
  return {OpusMode::Celt, Full, celt[low]};
}

// A code-2 / VBR frame length: one byte below 252, two above. nullopt when truncated.
std::optional<std::pair<size_t, size_t>> frameLength(std::span<const uint8_t> p) {
  if (p.empty()) return std::nullopt;
  if (p[0] < 252) return std::pair{size_t(p[0]), size_t(1)};
  if (p.size() < 2) return std::nullopt;
  return std::pair{size_t(p[0]) + size_t(p[1]) * 4, size_t(2)};
}

}  // namespace

std::optional<uint32_t> OpusPacketShape::totalSamples(uint32_t clockRate) const noexcept {
  uint64_t numerator = uint64_t(frameDurationUs) * frames * clockRate;
  if (numerator % 1000000 != 0) return std::nullopt;
  return uint32_t(numerator / 1000000);
}

std::optional<OpusPacketShape> opusPacketShape(std::span<const uint8_t> payload) noexcept {
  if (payload.empty()) return std::nullopt;
  const uint8_t toc = payload[0];
  auto rest = payload.subspan(1);
  const Config cfg = decodeConfig(toc >> 3);
  uint8_t frames = 0;
  switch (toc & 3) {
    case 0: frames = 1; break;
    case 1:  // two equal frames
      if (rest.size() % 2 != 0) return std::nullopt;
      frames = 2;
      break;
    case 2: {  // two frames, the first one's length explicit
      auto len = frameLength(rest);
      if (!len || len->first > rest.size() - len->second) return std::nullopt;
      frames = 2;
      break;
    }
    default: {  // explicit count, optional VBR and padding
      if (rest.empty()) return std::nullopt;
      const uint8_t countByte = rest[0];
      frames = countByte & 0x3f;
      if (frames == 0 || frames > kMaxFrames) return std::nullopt;
      auto remaining = rest.subspan(1);
      // Padding: a run of 255s (254 bytes each) ended by a final byte; the total accumulates.
      size_t padding = 0;
      if (countByte & 0x40) {
        for (;;) {
          if (remaining.empty()) return std::nullopt;
          const uint8_t pad = remaining[0];
          remaining = remaining.subspan(1);
          if (pad != 255) {
            padding += pad;
            break;
          }
          padding += 254;
        }
      }
      if (padding > remaining.size()) return std::nullopt;
      const size_t bodies = remaining.size() - padding;
      if (!(countByte & 0x80)) {
        if (bodies % frames != 0) return std::nullopt;  // CBR: equal frames
      } else {
        // VBR: M-1 explicit lengths, the last frame implicit; all must fit.
        auto lengths = remaining.first(bodies);
        size_t used = 0;
        for (int i = 1; i < frames; ++i) {
          auto len = frameLength(lengths);
          if (!len) return std::nullopt;
          lengths = lengths.subspan(len->second);
          used += len->first + len->second;
        }
        if (used > bodies) return std::nullopt;
      }
    }
  }
  if (cfg.frameDurationUs * frames > kMaxPacketDurationUs) return std::nullopt;
  return OpusPacketShape{cfg.mode, cfg.bandwidth, (toc & 0x04) != 0, frames, cfg.frameDurationUs};
}

// --- codec_probe.rs ---

std::optional<AudioCodec> InboundCodecProbe::observe(std::span<const uint8_t> payload, AudioCodec active,
                                                     std::optional<uint32_t> frameSpan, uint32_t clockRate,
                                                     uint32_t negotiatedStep) noexcept {
  if (decided_ || active != AudioCodec::Mlow || !frameSpan) return std::nullopt;
  // The cadence gate: MLow and Opus SILK read TOC bits 4:3 alike at 10 and 20 ms, so agreement
  // is evidence only at the negotiated 960 step, where MLow totals are multiples of 640.
  auto shape = *frameSpan == negotiatedStep ? opusPacketShape(payload) : std::nullopt;
  if (!shape || shape->totalSamples(clockRate) != *frameSpan) {
    agreeing_ = 0;
    return std::nullopt;
  }
  if (++agreeing_ < 3) return std::nullopt;  // one could be coincidence; three is ~180 ms
  decided_ = true;
  return AudioCodec::Opus;
}

}  // namespace wa::voip
