#pragma once
// User messages waiting to go out, cut into DATA / I-DATA fragments only when
// a packet has room for them (RFC 9260 §6.9, RFC 8260 §2). Each message is
// stored once; a fragment is a view (offset, length) into it, shared with the
// retransmission queue until the peer acknowledges it.
//
// One queue per stream; a scheduler (RFC 8260 §3) picks the stream that sends
// next - per message with DATA (a message's fragments go back to back,
// §6.9), per fragment with I-DATA.
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <memory_resource>
#include <optional>
#include <span>
#include <vector>

#include "common.h"
#include "sctp/options.h"

namespace wa::sctp {

struct OutParams {
  uint16_t stream = 0;
  uint32_t ppid = 0;
  bool unordered = false;
  // PR-SCTP (RFC 3758 / RFC 7496): abandon after this many retransmissions / at this time.
  std::optional<uint16_t> maxRetransmits;
  std::optional<std::chrono::steady_clock::time_point> expiresAt;
};

struct OutMessage : OutParams {
  OutMessage(const OutParams& p, std::span<const uint8_t> bytes, std::pmr::memory_resource* memory)
      : OutParams(p), data(bytes.begin(), bytes.end(), memory) {}
  std::pmr::vector<uint8_t> data;
  size_t cut = 0;      // bytes already cut into fragments
  uint32_t seq = 0;    // SSN (DATA) or MID (I-DATA), assigned with the first fragment
  uint32_t fsn = 0;    // I-DATA: next fragment sequence number
  uint64_t order = 0;  // enqueue order (FCFS)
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
  explicit SendQueue(std::pmr::memory_resource* memory = std::pmr::get_default_resource()) : memory_(memory) {}
  void setScheduler(Scheduler s) noexcept { scheduler_ = s; }
  void setPriority(uint16_t stream, uint16_t priority);
  void push(const OutParams& params, std::span<const uint8_t> data);
  // The next fragment of at most `maxPayload` bytes, or nullopt when nothing can go.
  std::optional<Fragment> next(size_t maxPayload, bool idata);
  // Size of the payload the next call would produce, without cutting it.
  [[nodiscard]] std::optional<size_t> peekSize(size_t maxPayload, bool idata) const;

  // Stream reset (RFC 6525 §5.1.2): a paused stream still sends what was queued
  // before pause(), then nothing until resumed.
  void pause(std::span<const uint16_t> streams);
  void resume(std::span<const uint16_t> streams);
  [[nodiscard]] bool drained(uint16_t stream) const;  // nothing left to send before the reset
  void resetSequence(uint16_t stream);                // SSN / MID back to 0

  // PR-SCTP: drops the queued messages whose lifetime has ended, except the
  // partly sent ones: those are returned, for the caller to abandon and discard.
  std::vector<std::shared_ptr<const OutMessage>> expire(std::chrono::steady_clock::time_point now);
  bool discard(const OutMessage* m);  // the unsent rest of an abandoned message; false: not queued

  [[nodiscard]] bool empty() const noexcept { return total_ == 0; }
  [[nodiscard]] size_t buffered(uint16_t stream) const;
  [[nodiscard]] size_t buffered() const noexcept { return total_; }
  void clear();

 private:
  struct Stream {
    explicit Stream(std::pmr::memory_resource* memory) : queue(memory) {}
    std::pmr::deque<std::shared_ptr<OutMessage>> queue;
    uint16_t priority = 256;
    uint64_t finish = 0;                 // WFQ virtual finish time
    std::optional<uint64_t> pausedFrom;  // messages of this order or later wait
    uint16_t nextSsn = 0;
    uint32_t nextMid = 0, nextUnorderedMid = 0;
    size_t buffered = 0;
  };
  Stream& stream(uint16_t id) { return streams_.try_emplace(id, memory_).first->second; }
  [[nodiscard]] bool eligible(const Stream& s) const;
  [[nodiscard]] std::optional<uint16_t> pickUncached(bool idata) const;
  [[nodiscard]] std::optional<uint16_t> pick(bool idata) const {  // peekSize then next: one choice
    if (!picked_ || pickedFor_ != idata) {
      picked_ = pickUncached(idata);
      pickedFor_ = idata;
    }
    return *picked_;
  }

  std::pmr::memory_resource* memory_;
  std::map<uint16_t, Stream> streams_;
  Scheduler scheduler_ = Scheduler::RoundRobin;
  std::optional<uint16_t> current_;                        // DATA: the stream whose message is half sent
  mutable std::optional<std::optional<uint16_t>> picked_;  // pick()'s answer, until the queue changes
  mutable bool pickedFor_ = false;
  uint16_t lastStream_ = 0xffff;
  uint64_t order_ = 0, virtualTime_ = 0;
  std::optional<std::chrono::steady_clock::time_point> nextExpiry_;  // nothing expires before it
  size_t total_ = 0;
};

}  // namespace wa::sctp
