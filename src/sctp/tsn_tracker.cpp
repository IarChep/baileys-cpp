#include "sctp/tsn_tracker.h"

#include <algorithm>

#include "sctp/tsn.h"

namespace wa::sctp {

TsnTracker::TsnTracker() : bits_(kBits / 64) {}

void TsnTracker::reset(uint32_t cumAck) noexcept {
  std::ranges::fill(bits_, 0);
  head_ = 0;
  cumAck_ = cumAck;
  highest_ = 0;
  dupCount_ = 0;
}

bool TsnTracker::bit(uint32_t offset) const noexcept {
  const size_t i = (head_ + offset - 1) % kBits;
  return (bits_[i / 64] >> (i % 64)) & 1;
}

void TsnTracker::set(uint32_t offset) noexcept {
  const size_t i = (head_ + offset - 1) % kBits;
  bits_[i / 64] |= uint64_t{1} << (i % 64);
}

void TsnTracker::advance() noexcept {
  // ponytail: one bit per step; skip whole words with std::countr_one if SACK processing shows in profiles.
  while (highest_ != 0 && bit(1)) {
    const size_t i = head_ % kBits;
    bits_[i / 64] &= ~(uint64_t{1} << (i % 64));
    head_ = (head_ + 1) % kBits;
    cumAck_ = tsnNext(cumAck_);
    --highest_;
  }
}

TsnTracker::Seen TsnTracker::observe(uint32_t tsn) noexcept {
  const uint32_t offset = tsnDistance(cumAck_, tsn);
  const bool past = offset == 0 || offset > 0x80000000u;  // at or before the ack point
  if (past || (offset <= highest_ && bit(offset))) {
    if (dupCount_ < kMaxDuplicates) dups_[dupCount_++] = tsn;
    return Seen::Duplicate;
  }
  if (offset > kWindow) return Seen::TooFar;
  set(offset);
  highest_ = std::max(highest_, offset);
  advance();
  return Seen::New;
}

void TsnTracker::forwardTo(uint32_t tsn) noexcept {
  for (uint32_t offset = tsnDistance(cumAck_, tsn); offset != 0 && offset < 0x80000000u; --offset) {
    // Skip the gap by marking it received, then let advance() move over it.
    if (offset > kWindow) {  // too far to walk: restart the window there
      reset(tsn);
      return;
    }
    set(offset);
    highest_ = std::max(highest_, offset);
  }
  advance();
}

std::vector<GapBlock> TsnTracker::gaps(size_t max) const {
  std::vector<GapBlock> out;
  for (uint32_t off = 1; off <= highest_ && out.size() < max;) {
    if (!bit(off)) {
      ++off;
      continue;
    }
    const uint32_t start = off;
    while (off <= highest_ && bit(off)) ++off;
    out.push_back({static_cast<uint16_t>(start), static_cast<uint16_t>(off - 1)});
  }
  return out;
}

}  // namespace wa::sctp
