#pragma once
// RTCP for WhatsApp calls: compact reports (PT 208/209), Sender Report with
// WhatsApp's SDES CNAME and reception block, PLI, keyframe-request parsing,
// per-stream reception statistics, and SRTCP (E2E keys, 10-byte HMAC-SHA1 tag).
//
// Port of meowcaller rtp/rtcp.go and srtp/e2e.go (SRTCP) @ c48c3e2 (Rajeh
// Taher, MIT), ports of whatsapp-rust wacore/src/voip/{rtcp,e2e_srtp}.rs
// (João Lucas de Oliveira Lopes, MIT).
#include <array>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <utility>

#include "common.h"
#include "voip/keys.h"
#include "voip/rtp.h"

namespace wa::voip {

inline constexpr uint8_t kRtcpSr = 200, kRtcpSdes = 202, kRtcpPsfb = 206, kRtcpCompact = 208, kRtcpCompact2 = 209;
inline constexpr size_t kSrtcpTagLen = 10, kSrtcpTrailerLen = 4 + kSrtcpTagLen;
inline constexpr size_t kCnameLen = 18;

// RFC 3550 report block for one received stream.
struct ReceptionReport {
  uint32_t ssrc = 0;
  uint8_t fractionLost = 0;
  int32_t cumulativeLost = 0;  // 24-bit on the wire
  uint32_t extendedHighestSequence = 0;
  uint32_t jitter = 0;
  uint32_t lastSenderReport = 0;
  uint32_t delaySinceLastSenderReport = 0;
};

[[nodiscard]] std::array<uint8_t, 12> buildCompactRtcp208(uint32_t localSsrc, uint32_t remoteSsrc) noexcept;
[[nodiscard]] std::array<uint8_t, 8> buildCompactRtcp209(uint32_t localSsrc) noexcept;
// SR without report blocks; nowMs is wall-clock Unix milliseconds (NTP stamp).
[[nodiscard]] std::array<uint8_t, 28> buildSenderReport(uint32_t localSsrc, const SenderStats& stats,
                                                        uint64_t nowMs) noexcept;
// WhatsApp's randomised 18-byte CNAME ("xxxxx@pjxxxxxx.org") from 12 bytes of entropy.
[[nodiscard]] std::array<uint8_t, kCnameLen> buildWhatsappCname(const std::array<uint8_t, 12>& entropy) noexcept;
// The periodic compound SR (+ one reception block followed by WhatsApp's 24
// zero transport bytes) + SDES. profileExt sets the WhatsApp feedback profile
// bit (0x10) on both packets.
[[nodiscard]] Bytes buildSenderReportWithSdes(uint32_t localSsrc, const SenderStats& stats, uint64_t nowMs,
                                              const std::array<uint8_t, kCnameLen>& cname,
                                              const ReceptionReport* report, bool profileExt);
// RFC 4585 Picture Loss Indication for mediaSsrc.
[[nodiscard]] std::array<uint8_t, 12> buildPli(uint32_t senderSsrc, uint32_t mediaSsrc, bool profileExt) noexcept;

struct SenderReportTiming {
  uint32_t senderSsrc, ntpSeconds, ntpFraction;
};
// The first SR in a compound packet.
[[nodiscard]] std::optional<SenderReportTiming> parseSenderReportTiming(std::span<const uint8_t> compound) noexcept;
// Whether a compound packet carries a PLI or FIR for localVideoSsrc.
[[nodiscard]] bool requestsKeyframe(std::span<const uint8_t> compound, uint32_t localVideoSsrc) noexcept;

// Encrypts the body (after the 8-byte header) and appends E|index and the tag.
[[nodiscard]] Bytes protectSrtcp(const SrtpKeys& keys, uint32_t senderSsrc, uint32_t index,
                                 std::span<const uint8_t> rtcp);
// The plaintext and its SRTCP index; nullopt for a short or forged packet.
[[nodiscard]] std::optional<std::pair<Bytes, uint32_t>> unprotectSrtcp(const SrtpKeys& keys, uint32_t senderSsrc,
                                                                       std::span<const uint8_t> packet);

// One inbound RTP stream's loss / jitter / LSR state (RFC 3550 A.3, A.8).
// Thread-safe: the receive loop observes, the RTCP timer reports.
class ReceptionStats {
 public:
  void observe(uint32_t ssrc, uint16_t seq, uint32_t rtpTimestamp, uint64_t arrivalMs, uint32_t clockRate);
  void observeSenderReport(uint32_t senderSsrc, uint32_t ntpSeconds, uint32_t ntpFraction, uint64_t arrivalMs);
  // Interval loss resets on every call.
  [[nodiscard]] std::optional<ReceptionReport> report(uint64_t nowMs);

 private:
  struct State {
    bool hasSsrc = false, hasTransit = false, hasSenderReport = false;
    uint32_t ssrc = 0;
    uint16_t baseSeq = 0, maxSeq = 0;
    uint32_t cycles = 0, received = 0, expectedPrior = 0, receivedPrior = 0, transit = 0;
    uint64_t jitterQ4 = 0;
    uint32_t lastSr = 0;
    uint64_t lastSrAtMs = 0;
  };
  std::mutex mtx_;
  State s_;
};

}  // namespace wa::voip
