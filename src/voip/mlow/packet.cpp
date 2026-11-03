// Ports of whatsapp-rust wacore/src/voip/mlow/{toc,red,multiframe}.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
#include "voip/mlow/packet.h"

namespace wa::voip::mlow {

Toc parseToc(uint8_t b) noexcept {
  if ((b & 0xC0) == 0xC0) {
    // The CELT escape: bits 5:2 are a CELT mode, its low two bits the duration of
    // {2.5, 5, 10, 20} ms (2.5 rounded up: the slot is filled with silence).
    constexpr int kCeltMs[4] = {3, 5, 10, 20};
    return {.stdOpus = true, .frameMs = kCeltMs[(b >> 2) & 3]};
  }
  constexpr int kMs[4] = {10, 20, 60, 120};
  const bool bit1 = (b >> 1 & 1) != 0, vad = (b >> 6 & 1) != 0;
  return {.sid = (b >> 7) != 0,
          .vad = vad,
          .sampleRate = (b & 0x20) != 0 ? 32000 : 16000,
          .frameMs = kMs[(b >> 3) & 3],
          .fec = vad && bit1,
          .active = vad || bit1,
          .lowRate = (b >> 2 & 1) != 0,
          .stereo = (b & 1) != 0};
}

namespace {

// Walks the SplitRed header; onRedundant(frame) per block; returns the main frame.
template <class OnRedundant>
std::expected<RedFrame, RedError> walkRed(std::span<const uint8_t> p, OnRedundant onRedundant) {
  if (p.empty()) return std::unexpected(RedError::PktSizeZero);
  size_t cur = 0, rem = p.size(), blocks = 0;
  for (;;) {
    if (rem == 0) return std::unexpected(RedError::HeaderTooShort);
    if (p[cur] < 0x80) {  // the main marker ends the header
      if (rem <= 1) return std::unexpected(RedError::MainTooShort);
      break;
    }
    if (rem <= 2) return std::unexpected(RedError::RedundantTooShort);
    const size_t size = p[cur + 1];
    if (size + 2 >= rem) return std::unexpected(RedError::RedundantTooShort);
    cur += 2;
    rem -= size + 2;
    ++blocks;
  }
  const auto mainCode = static_cast<uint8_t>(p[cur] & 0x7f);
  size_t body = cur + 1;
  for (size_t i = 0; i < blocks; ++i) {
    const size_t size = p[i * 2 + 1];
    if (!onRedundant(RedFrame{p.subspan(body, size), static_cast<uint8_t>(p[i * 2] & 0x7f), false}))
      return std::unexpected(RedError::TooManyFrames);
    body += size;
  }
  return RedFrame{p.subspan(body, rem - 1), mainCode, true};
}

}  // namespace

std::expected<RedFrame, RedError> redMainFrame(std::span<const uint8_t> p) noexcept {
  return walkRed(p, [](const RedFrame&) { return true; });
}

std::expected<size_t, RedError> depackSplitRed(std::span<const uint8_t> p, std::span<RedFrame> out) noexcept {
  size_t n = 0;
  const auto main = walkRed(p, [&](const RedFrame& f) {
    if (n + 1 >= out.size()) return false;  // keep a slot for the main frame
    out[n++] = f;
    return true;
  });
  if (!main) return std::unexpected(main.error());
  if (n >= out.size()) return std::unexpected(RedError::TooManyFrames);
  out[n++] = *main;
  return n;
}

bool isMultiframe(std::span<const uint8_t> payload) noexcept {
  return payload.size() >= 2 && (payload[0] & 0xC0) != 0xC0 && (payload[0] & 0x82) == 0x82;
}

std::expected<Multiframe, MultiframeError> splitMultiframe(std::span<const uint8_t> payload) noexcept {
  constexpr uint8_t kCountMask = 0x3f, kPaddingFlag = 0x40;
  if (payload.size() < 2) return std::unexpected(MultiframeError::Truncated);
  const uint8_t countByte = payload[1];
  const size_t frames = countByte & kCountMask;
  if (frames == 0 || frames > kMaxMultiframes) return std::unexpected(MultiframeError::BadFrameCount);
  std::span<const uint8_t> rest = payload.subspan(2);

  // Opus padding: 255s add 254 each, the next byte the rest. No overflow: at most 254 per byte.
  size_t padding = 0;
  if ((countByte & kPaddingFlag) != 0) {
    for (;;) {
      if (rest.empty()) return std::unexpected(MultiframeError::Truncated);
      const uint8_t b = rest[0];
      rest = rest.subspan(1);
      padding += b == 255 ? 254 : b;
      if (b != 255) break;
    }
  }

  // One length per frame but the last, Opus one-or-two-byte encoding.
  Multiframe out;
  std::array<size_t, kMaxMultiframes> lengths{};
  size_t declared = 0;
  for (size_t i = 0; i + 1 < frames; ++i) {
    if (rest.empty()) return std::unexpected(MultiframeError::Truncated);
    size_t length = rest[0];
    if (length < 252) {
      rest = rest.subspan(1);
    } else {
      if (rest.size() < 2) return std::unexpected(MultiframeError::Truncated);
      length += rest[1] * size_t{4};
      rest = rest.subspan(2);
    }
    lengths[i] = length;
    declared += length;
  }
  if (rest.size() < padding) return std::unexpected(MultiframeError::LengthOverrun);
  const size_t bodies = rest.size() - padding;
  if (bodies < declared) return std::unexpected(MultiframeError::LengthOverrun);
  const size_t last = bodies - declared;
  if (last == 0) return std::unexpected(MultiframeError::EmptySubFrame);
  lengths[frames - 1] = last;

  for (size_t i = 0; i < frames; ++i) {
    if (lengths[i] == 0) return std::unexpected(MultiframeError::EmptySubFrame);
    if (lengths[i] > rest.size()) return std::unexpected(MultiframeError::LengthOverrun);
    out.frames[i] = rest.first(lengths[i]);
    rest = rest.subspan(lengths[i]);
  }
  out.count = frames;
  return out;
}

}  // namespace wa::voip::mlow
