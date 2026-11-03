#pragma once
// The receiver's view of the TSNs (RFC 9260 §6.2, §6.7): the cumulative TSN
// ack point, a bitmap of what arrived above it, and the duplicates since the
// last SACK. The bitmap (8 KiB) appears with the first gap: TSNs in order only
// move the ack point. A TSN more than 65535 past it is refused, which also
// keeps every Gap Ack Block offset within 16 bits.
#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "sctp/wire.h"

namespace wa::sctp {

class TsnTracker {
 public:
  static constexpr uint32_t kWindow = 65535;  // TSNs tracked above the ack point
  static constexpr size_t kMaxDuplicates = 32;

  enum class Seen : uint8_t { New, Duplicate, TooFar };

  TsnTracker();
  void reset(uint32_t cumAck) noexcept;  // the peer's initial TSN - 1
  Seen observe(uint32_t tsn) noexcept;
  // FORWARD-TSN (RFC 3758 §3.6): everything up to `tsn` counts as received.
  void forwardTo(uint32_t tsn) noexcept;

  [[nodiscard]] uint32_t cumAck() const noexcept { return cumAck_; }
  [[nodiscard]] bool hasGaps() const noexcept { return highest_ != 0; }
  // Up to `max` Gap Ack Blocks, as offsets from cumAck().
  void gaps(size_t max, std::vector<GapBlock>& out) const;
  [[nodiscard]] std::vector<GapBlock> gaps(size_t max) const {
    std::vector<GapBlock> out;
    gaps(max, out);
    return out;
  }
  [[nodiscard]] std::span<const uint32_t> duplicates() const noexcept { return {dups_.data(), dupCount_}; }
  void clearDuplicates() noexcept { dupCount_ = 0; }

 private:
  [[nodiscard]] bool bit(uint32_t offset) const noexcept;  // TSN cumAck_ + offset, offset >= 1
  void set(uint32_t offset) noexcept;
  void advance() noexcept;  // moves the ack point over the received run after it

  static constexpr size_t kBits = 65536;
  std::vector<uint64_t> bits_;  // empty until a gap; a ring: bit (head_ + offset - 1) % kBits <-> TSN cumAck_ + offset
  size_t head_ = 0;
  uint32_t cumAck_ = 0;
  uint32_t highest_ = 0;  // offset of the highest TSN received above the ack point, 0 when none
  std::array<uint32_t, kMaxDuplicates> dups_{};
  size_t dupCount_ = 0;
};

}  // namespace wa::sctp
