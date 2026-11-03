#pragma once
// H.264 for WhatsApp video: Annex B splitting, RFC 6184 packetization (single NAL /
// FU-A / STAP-A out and in) and reassembly into access units. The library never
// encodes or decodes pixels: the application hands over and gets back Annex B
// access units.
//
// Port of whatsapp-rust wacore/src/voip/h264.rs @ 0d1373a8 (João Lucas de Oliveira
// Lopes, Carmine Paolino, MIT), with meowcaller rtp/h264.go @ c48c3e2 (Rajeh Taher,
// MIT) for the access-unit assembler's loss handling.
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "common.h"

namespace wa::voip {

inline constexpr size_t kH264SingleNalMax = 960;        // a larger NAL goes out as FU-A
inline constexpr size_t kH264MaxAccessUnit = 4u << 20;  // 4 MiB
inline constexpr uint8_t kNalIdr = 5, kNalSei = 6, kNalSps = 7, kNalPps = 8, kNalAud = 9;

// The NAL units of an Annex B buffer (3- and 4-byte start codes; trailing zero bytes trimmed).
[[nodiscard]] std::vector<std::span<const uint8_t>> splitAnnexB(std::span<const uint8_t> annexB);
[[nodiscard]] uint8_t nalType(std::span<const uint8_t> nal) noexcept;  // 0 for an empty one
[[nodiscard]] bool auHasIdr(std::span<const uint8_t> annexB);

// One access unit -> RTP payloads: AUDs dropped, SEI dropped before the first slice,
// a slice <= kH264SingleNalMax as a single NAL else as FU-A fragments of <= 958 bytes split
// evenly, parameter sets aggregated into STAP-A while it stays <= kH264SingleNalMax.
[[nodiscard]] std::vector<Bytes> packetizeAu(std::span<const uint8_t> annexB);

// RTP payloads of one stream -> Annex B access units (4-byte start codes).
class H264Depacketizer {
 public:
  struct AccessUnit {
    Bytes annexB;
    uint32_t timestamp = 0;
  };
  struct Result {
    std::vector<AccessUnit> accessUnits;  // completed and decodable (from an IDR on after a loss)
    bool keyframeNeeded = false;          // a loss just broke the stream: ask for an IDR (once per loss)
  };
  // An access unit completes on its marker, or when a newer timestamp starts. A packet
  // older than the expected sequence number (late, duplicate) is dropped and changes nothing.
  Result push(uint16_t seq, uint32_t timestamp, bool marker, std::span<const uint8_t> payload);
  [[nodiscard]] bool waitingForKeyframe() const noexcept { return needIdr_; }

 private:
  void dropPartial();
  void loss(Result& r);
  void appendNal(std::span<const uint8_t> nal, Result& r);
  void complete(Result& r);

  Bytes au_, fu_;  // the open access unit; the open FU-A NAL
  bool fuOpen_ = false, auOpen_ = false;
  uint32_t auTimestamp_ = 0;
  std::optional<uint32_t> lastCompleted_;
  std::optional<uint16_t> nextSeq_;
  bool needIdr_ = false;
};

// A raw Annex B byte stream (a .h264 file, an encoder's pipe) -> access units: a new one
// starts at an AUD, or at a slice whose first_mb_in_slice is 0 once the current one has a slice.
class AccessUnitSplitter {
 public:
  [[nodiscard]] std::vector<Bytes> push(std::span<const uint8_t> bytes);
  [[nodiscard]] std::vector<Bytes> flush();  // what is left at the end of the stream

 private:
  void addNal(std::span<const uint8_t> nal, std::vector<Bytes>& out);
  Bytes pending_;  // bytes not yet known to hold whole NALs
  Bytes au_;
  bool auHasSlice_ = false;
};

}  // namespace wa::voip
