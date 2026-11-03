#pragma once
// RTP for WhatsApp calls: headers with the 0xdebe extension, the send-side
// sequencer, ROC tracking, and the E2E-SRTP + WARP media pipeline.
//
// Port of meowcaller rtp/rtp.go, srtp/e2e.go (ROC trackers), session.go
// (MediaPipeline) @ c48c3e2 (Rajeh Taher, MIT), ports of whatsapp-rust
// wacore/src/voip/{rtp,e2e_srtp,session}.rs (João Lucas de Oliveira Lopes, MIT).
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include "common.h"
#include "voip/keys.h"

namespace wa::voip {

inline constexpr uint8_t kPayloadTypeAudio = 120;  // MLow and Opus alike; the codec is negotiated
// What else a WhatsApp peer sends audio on (whatsapp-rust is_whatsapp_opus_rtp_payload):
// RFC 7587 Opus on a 48 kHz clock, MLow with redundancy ("mlow-red-1"), MLow on its own type.
inline constexpr uint8_t kPayloadTypeOpus48k = 111, kPayloadTypeMlowRed = 121, kPayloadTypeMlowSeparate = 122;
[[nodiscard]] constexpr bool isAudioPayloadType(uint8_t pt) noexcept {
  return pt == kPayloadTypeAudio || pt == kPayloadTypeOpus48k || pt == kPayloadTypeMlowRed ||
         pt == kPayloadTypeMlowSeparate;
}
inline constexpr uint16_t kWhatsappExtProfile = 0xdebe;
inline constexpr uint32_t kDtxExtensionWord = 0x30010000;

struct RtpHeader {
  bool marker = false;
  uint8_t payloadType = kPayloadTypeAudio;
  uint16_t seq = 0;
  uint32_t timestamp = 0;
  uint32_t ssrc = 0;
  // Header extension (X bit): WhatsApp always sends profile 0xdebe, with no
  // words for speech, the DTX word for comfort noise, more for video.
  std::optional<uint16_t> extProfile;
  Bytes extData;  // a multiple of 4 bytes
};

// Fixed header (no CSRCs) + extension.
[[nodiscard]] Bytes encodeRtpHeader(const RtpHeader& header);
// Version-2 header with its CSRCs and extension; nullopt when malformed or truncated.
[[nodiscard]] std::optional<RtpHeader> parseRtpHeader(std::span<const uint8_t> packet);
[[nodiscard]] std::optional<size_t> rtpHeaderLength(std::span<const uint8_t> packet) noexcept;

// DTX / comfort-noise frames: RFC Opus 0x10, MLow 0x90, warm-up shapes.
[[nodiscard]] bool isDtxPayload(std::span<const uint8_t> payload) noexcept;

// Send-side sequencer for one audio SSRC: seq from 1, timestamp from 0 in
// steps of samplesPerPacket; the first speech frame carries the marker.
class RtpStream {
 public:
  RtpStream(uint32_t ssrc, uint32_t samplesPerPacket) noexcept : ssrc_(ssrc), samplesPerPacket_(samplesPerPacket) {}
  [[nodiscard]] RtpHeader next(std::span<const uint8_t> payload, bool marker);

 private:
  uint32_t ssrc_;
  uint32_t samplesPerPacket_;
  uint16_t seq_ = 1;
  uint32_t timestamp_ = 0;
  bool speechStarted_ = false;
};

// Rollover counter of a monotonic sender: bumps on the 0xffff -> 0 wrap.
// ---- video (port of whatsapp-rust wacore/src/voip/rtp.rs @ 0d1373a8)

inline constexpr uint8_t kPayloadTypeH264 = 97;
inline constexpr uint32_t kVideoClockRate = 90000;
inline constexpr uint8_t kVideoFrameInfoIdr = 0x08;  // media frame info: keyframe; low 2 bits: rotation

// The four one-byte-header elements WhatsApp's video sender puts in its 0xdebe
// extension: ids 3 (frame info), 5 (initial bandwidth), 6 (ms from capture to
// send), 9 (transport sequence).
struct VideoRtpExtension {
  uint8_t mediaFrameInfo = 0;
  uint16_t initialBandwidth = 0;
  int16_t shortOffset = 0;
  uint16_t transportSequence = 0;
};
[[nodiscard]] Bytes encodeVideoExtension(const VideoRtpExtension& e);  // 12 bytes, for RtpHeader::extData
// That exact layout under the 0xdebe profile, else nullopt (audio's DTX word, other senders).
[[nodiscard]] std::optional<VideoRtpExtension> parseVideoExtension(const RtpHeader& header);
[[nodiscard]] constexpr int videoRotation(uint8_t mediaFrameInfo) noexcept { return mediaFrameInfo & 3; }
// A frame's duration as 90 kHz ticks; 0 (unknown) is 15 fps.
[[nodiscard]] uint32_t videoStrideTicks(std::chrono::microseconds frameDuration) noexcept;

// Send-side sequencer of the video SSRC: seq from 1, transport sequence from 0; every
// packet of an access unit shares its timestamp, the last one carries the marker and
// moves the timestamp on by strideTicks.
class VideoRtpStream {
 public:
  explicit VideoRtpStream(uint32_t ssrc) noexcept : ssrc_(ssrc) {}
  [[nodiscard]] RtpHeader next(bool lastInAu, uint8_t mediaFrameInfo, uint32_t strideTicks);

 private:
  uint32_t ssrc_;
  uint16_t seq_ = 1, transportSeq_ = 0;
  uint32_t timestamp_ = 0;
};

class SendRoc {
 public:
  uint32_t advance(uint16_t seq) noexcept;

 private:
  uint32_t roc_ = 0;
  uint16_t last_ = 0;
  bool init_ = false;
};

// RFC 3711 index guessing for a receiver: estimate() is side-effect free, so a
// packet that fails authentication never moves the state; commit() it after.
class RecvRoc {
 public:
  [[nodiscard]] uint32_t estimate(uint16_t seq) const noexcept;
  void commit(uint32_t roc, uint16_t seq) noexcept;

 private:
  uint32_t roc_ = 0;
  uint16_t highest_ = 0;
  bool init_ = false;
};

// libsrtp-style replay window over the 48-bit packet index (roc << 16 | seq):
// the highest authenticated index and a 64-packet bitmap behind it. A packet
// already seen, or older than the window, is a replay (or too late to play).
class ReplayWindow {
 public:
  static constexpr uint64_t kSize = 64;
  [[nodiscard]] bool accepts(uint64_t index) const noexcept;
  void mark(uint64_t index) noexcept;  // only after the packet authenticated

 private:
  uint64_t highest_ = 0;
  uint64_t seen_ = 0;  // bit i: highest_ - i was accepted
  bool init_ = false;
};

struct SenderStats {
  uint32_t packetsSent = 0;
  uint32_t octetsSent = 0;
  uint32_t rtpTimestamp = 0;
};

// One call's 1:1 media protection: sends under keys derived from our own
// participant id, receives under the peer's. Thread-safe (send and receive
// have separate locks; rekeyRecv may come from the signaling thread).
class MediaPipeline {
 public:
  MediaPipeline(std::span<const uint8_t> callKey, std::string_view selfJid, std::string_view peerJid, uint32_t ssrc,
                uint32_t samplesPerPacket);

  // Audio payload -> RTP header (sequenced) + encrypted payload + WARP tag.
  [[nodiscard]] Bytes protectAudio(std::span<const uint8_t> payload);
  // Same for a caller-built header (video, app data).
  [[nodiscard]] Bytes protectRtp(const RtpHeader& header, std::span<const uint8_t> payload);
  // Verifies the tag, then decrypts; nullopt for a malformed, forged or replayed packet.
  [[nodiscard]] std::optional<std::pair<RtpHeader, Bytes>> unprotect(std::span<const uint8_t> packet);
  // The answering device differs from the one the call was keyed for.
  void rekeyRecv(std::span<const uint8_t> callKey, std::string_view peerJid);
  [[nodiscard]] SenderStats stats() const noexcept;

 private:
  Bytes protectLocked(const RtpHeader& header, std::span<const uint8_t> payload);

  std::mutex sendMtx_;
  SrtpKeys sendKeys_;
  RtpStream stream_;
  SendRoc sendRoc_;
  std::mutex recvMtx_;
  SrtpKeys recvKeys_;
  RecvRoc recvRoc_;
  ReplayWindow replay_;
  std::atomic<uint32_t> packetsSent_{0}, octetsSent_{0}, rtpTimestamp_{0};
};

}  // namespace wa::voip
