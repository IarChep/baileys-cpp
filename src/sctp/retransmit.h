#pragma once
// DATA in flight and the sender's congestion state (RFC 9260 §6.2.1, §6.3.3,
// §7.2): what the peer's SACKs acknowledge, what is lost (T3 expiry or three
// miss indications), and how much new data cwnd and the peer's rwnd allow.
#include <chrono>
#include <cstdint>
#include <deque>
#include <memory_resource>
#include <optional>
#include <vector>

#include "sctp/send_queue.h"
#include "sctp/wire.h"

namespace wa::sctp {

struct InFlight {
  uint32_t tsn = 0;
  Fragment frag;
  bool gapAcked = false;
  bool retransmit = false;         // marked lost, waiting to go out again
  bool fastRetransmitted = false;  // §7.2.4: at most once by fast retransmit
  bool abandoned = false;          // PR-SCTP: given up, skipped by FORWARD-TSN
  uint8_t misses = 0;              // miss indications
  uint16_t sends = 1;
  std::chrono::steady_clock::time_point sentAt;
};

class Retransmitter {
 public:
  explicit Retransmitter(std::pmr::memory_resource* memory = std::pmr::get_default_resource()) : q_(memory) {}
  void reset(uint32_t initialTsn, uint32_t peerRwnd, size_t mtu);

  [[nodiscard]] uint32_t assignTsn() noexcept;
  void sent(InFlight c);  // a new DATA chunk went out

  struct SackResult {
    bool cumAdvanced = false;
    bool fastRetransmit = false;  // chunks were marked for fast retransmission
    // §6.3.1: the newest newly acknowledged chunk's RTT, if it was sent only once (Karn's rule).
    std::optional<std::chrono::microseconds> rtt;
  };
  // A SACK (or the cumulative ack of a SHUTDOWN: gaps empty, rwnd unchanged).
  SackResult onSack(uint32_t cumAck, std::optional<uint32_t> aRwnd, const GapRange& gaps,
                    std::chrono::steady_clock::time_point now);
  // §6.3.3 E1-E3 + §7.2.3. With PR-SCTP, chunks past their policy are abandoned instead.
  void onT3Expired(std::chrono::steady_clock::time_point now);

  // PR-SCTP (RFC 3758 §3.5).
  void setPartialReliability(bool on) noexcept { prsctp_ = on; }
  void abandon(const OutMessage* m);  // every fragment of the message
  // A TSN that is abandoned from the start: the end of a message whose rest is never sent.
  void addAbandoned(uint32_t tsn, Fragment placeholder);
  // Messages abandoned since the last call (the caller drops their unsent rest).
  std::vector<std::shared_ptr<const OutMessage>> takeAbandoned();
  struct Skipped {
    uint16_t stream;
    bool unordered;
    uint32_t seq;  // SSN or MID
  };
  struct Forward {
    uint32_t newCumTsn;
    std::vector<Skipped> skipped;  // ordered DATA: highest SSN per stream; I-DATA: every message
  };
  // The FORWARD-TSN to send when the Advanced.Peer.Ack.Point is past the peer's cumulative ack.
  [[nodiscard]] std::optional<Forward> forwardTsn(bool idata) const;

  // §6.1 A, B: may a new chunk of `bytes` go out now?
  [[nodiscard]] bool mayStartNew(size_t bytes) const noexcept;
  // Chunks marked for retransmission, oldest first.
  [[nodiscard]] InFlight* nextRetransmit() noexcept;
  void retransmitted(InFlight& c, std::chrono::steady_clock::time_point now);

  [[nodiscard]] bool empty() const noexcept { return q_.empty(); }
  [[nodiscard]] bool hasInFlight(uint16_t stream) const noexcept;  // abandoned, unacknowledged chunks included
  [[nodiscard]] size_t flightSize() const noexcept { return flight_; }
  [[nodiscard]] uint32_t cwnd() const noexcept { return cwnd_; }
  [[nodiscard]] uint32_t ssthresh() const noexcept { return ssthresh_; }
  [[nodiscard]] uint32_t rwnd() const noexcept { return rwnd_; }
  [[nodiscard]] uint32_t peerRwnd() const noexcept { return peerRwnd_; }
  [[nodiscard]] uint32_t cumAck() const noexcept { return cumAck_; }
  [[nodiscard]] uint32_t nextTsn() const noexcept { return nextTsn_; }  // the next one assignTsn() gives
  [[nodiscard]] bool inFastRecovery() const noexcept { return fastRecovery_; }

 private:
  void updateRwnd() noexcept;
  [[nodiscard]] bool pastPolicy(const InFlight& c, std::chrono::steady_clock::time_point now) const;
  void markLost(InFlight& c, std::chrono::steady_clock::time_point now);  // retransmit or abandon

  std::pmr::deque<InFlight> q_;  // by TSN
  size_t marked_ = 0;            // chunks with `retransmit` set
  uint32_t nextTsn_ = 0, cumAck_ = 0;
  size_t mtu_ = 1200;
  size_t flight_ = 0;  // payload bytes outstanding and not gap-acked
  uint32_t peerRwnd_ = 0, rwnd_ = 0;
  uint32_t cwnd_ = 0, ssthresh_ = 0, partialBytesAcked_ = 0;
  bool fastRecovery_ = false;
  bool prsctp_ = false;
  std::vector<std::shared_ptr<const OutMessage>> abandoned_;
  uint32_t fastRecoveryExit_ = 0;
};

}  // namespace wa::sctp
