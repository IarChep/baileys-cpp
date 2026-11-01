#pragma once
// User messages waiting to go out, cut into DATA / I-DATA fragments only when
// a packet has room for them (RFC 9260 §6.9, RFC 8260 §2). Each message is
// stored once; a fragment is a view (offset, length) into it, shared with the
// retransmission queue until the peer acknowledges it.
#include <chrono>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <unordered_map>

#include "common.h"

namespace wa::sctp {

struct OutMessage {
  uint16_t stream = 0;
  uint32_t ppid = 0;
  bool unordered = false;
  Bytes data;
  size_t cut = 0;    // bytes already cut into fragments
  uint32_t seq = 0;  // SSN (DATA) or MID (I-DATA), assigned with the first fragment
  uint32_t fsn = 0;  // I-DATA: next fragment sequence number
};

struct Fragment {
  std::shared_ptr<const OutMessage> msg;
  size_t offset = 0, length = 0;
  bool beginning = false, ending = false;
  uint32_t fsn = 0;
  [[nodiscard]] std::span<const uint8_t> payload() const { return std::span(msg->data).subspan(offset, length); }
};

class SendQueue {
 public:
  void push(OutMessage m);
  // The next fragment of at most `maxPayload` bytes, or nullopt when nothing
  // is queued. DATA keeps a message's fragments back to back (§6.9); I-DATA
  // takes one fragment per stream in turn, so a large message on one stream
  // does not hold up the others.
  std::optional<Fragment> next(size_t maxPayload, bool idata);
  // Size of the payload the next call would produce, without cutting it.
  [[nodiscard]] std::optional<size_t> peekSize(size_t maxPayload, bool idata) const;
  [[nodiscard]] bool empty() const noexcept { return queue_.empty(); }
  [[nodiscard]] size_t buffered(uint16_t stream) const;
  [[nodiscard]] size_t buffered() const noexcept { return total_; }
  void clear();

 private:
  [[nodiscard]] size_t pick(bool idata) const;  // index into queue_

  std::deque<std::shared_ptr<OutMessage>> queue_;  // in the order the user sent them
  std::unordered_map<uint16_t, uint16_t> nextSsn_;
  std::unordered_map<uint16_t, uint32_t> nextMid_, nextUnorderedMid_;
  std::unordered_map<uint16_t, size_t> buffered_;
  size_t total_ = 0;
  uint16_t lastStream_ = 0xffff;
};

}  // namespace wa::sctp
