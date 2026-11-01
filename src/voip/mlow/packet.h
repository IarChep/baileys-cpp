#pragma once
// Ports of whatsapp-rust wacore/src/voip/mlow/{toc,red,multiframe}.rs @ 0d1373a8
// (João Lucas de Oliveira Lopes, MIT). The wire layers around one MLow frame:
// SplitRed (the mlow-red payload type) outside, then an optional multiframe
// envelope, then frames that start with the TOC byte.
#include <array>
#include <cstdint>
#include <expected>
#include <span>

namespace wa::voip::mlow {

// The TOC byte. bit7 SID, bit6 VAD, bit5 rate (16/32 kHz), bits4:3 frame size
// {10,20,60,120} ms, bit2 low rate, bit1 FEC, bit0 stereo; (b & 0xC0) == 0xC0
// is the in-profile escape to a standard Opus/CELT frame.
struct Toc {
  bool stdOpus = false, sid = false, vad = false;
  int sampleRate = 16000, frameMs = 0;
  bool fec = false;     // carries an LBRR copy of the previous frame
  bool active = false;  // coded as active voice (gates two LSF symbols)
  bool lowRate = false, stereo = false;
};
Toc parseToc(uint8_t b) noexcept;

// SplitRed: [N x (0x80|timecode, size)] [main marker (high bit clear)] [N bodies] [main body].
struct RedFrame {
  std::span<const uint8_t> data;
  uint8_t timeCode = 0;
  bool isMain = false;
};
enum class RedError { PktSizeZero, HeaderTooShort, RedundantTooShort, MainTooShort, TooManyFrames };
// The main frame alone (all the decoder needs): no limit on the redundant blocks.
std::expected<RedFrame, RedError> redMainFrame(std::span<const uint8_t> p) noexcept;
// Every frame, redundant blocks in header order then the main one; TooManyFrames past out.size().
std::expected<size_t, RedError> depackSplitRed(std::span<const uint8_t> p, std::span<RedFrame> out) noexcept;

// Multiframe: several whole MLow packets in one payload (how 120 ms is sent).
inline constexpr size_t kMaxMultiframes = 18;
enum class MultiframeError { Truncated, BadFrameCount, LengthOverrun, EmptySubFrame };
struct Multiframe {
  std::array<std::span<const uint8_t>, kMaxMultiframes> frames;
  size_t count = 0;
};
// Checked before the TOC: under the TOC grammar the indicator reads as a SID.
bool isMultiframe(std::span<const uint8_t> payload) noexcept;
std::expected<Multiframe, MultiframeError> splitMultiframe(std::span<const uint8_t> payload) noexcept;

}  // namespace wa::voip::mlow
