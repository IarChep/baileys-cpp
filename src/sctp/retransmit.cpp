#include "sctp/retransmit.h"

#include <algorithm>

#include "sctp/tsn.h"

namespace wa::sctp {

void Retransmitter::reset(uint32_t initialTsn, uint32_t peerRwnd, size_t mtu) {
  q_.clear();
  nextTsn_ = initialTsn;
  cumAck_ = tsnNext(initialTsn, 0xffffffffu);  // initial TSN - 1
  mtu_ = mtu;
  flight_ = 0;
  peerRwnd_ = rwnd_ = peerRwnd;
  // §7.2.1
  cwnd_ = static_cast<uint32_t>(std::min(4 * mtu, std::max<size_t>(2 * mtu, 4380)));
  ssthresh_ = peerRwnd;
  partialBytesAcked_ = 0;
  fastRecovery_ = false;
}

uint32_t Retransmitter::assignTsn() noexcept {
  const uint32_t t = nextTsn_;
  nextTsn_ = tsnNext(nextTsn_);
  return t;
}

void Retransmitter::sent(InFlight c) {
  flight_ += c.frag.length;
  q_.push_back(std::move(c));
  updateRwnd();
}

void Retransmitter::updateRwnd() noexcept {
  // §6.2.1: the peer's window minus what is still in flight to it.
  rwnd_ = flight_ >= peerRwnd_ ? 0 : static_cast<uint32_t>(peerRwnd_ - flight_);
}

bool Retransmitter::mayStartNew(size_t bytes) const noexcept {
  if (flight_ >= cwnd_) return false;     // §6.1 B
  return bytes <= rwnd_ || flight_ == 0;  // §6.1 A: one chunk may always be in flight
}

InFlight* Retransmitter::nextRetransmit() noexcept {
  for (InFlight& c : q_)
    if (c.retransmit) return &c;
  return nullptr;
}

void Retransmitter::retransmitted(InFlight& c, std::chrono::steady_clock::time_point now) {
  c.retransmit = false;
  ++c.sends;
  c.sentAt = now;
  flight_ += c.frag.length;
  updateRwnd();
}

Retransmitter::SackResult Retransmitter::onSack(uint32_t cumAck, std::optional<uint32_t> aRwnd, const GapRange& gaps,
                                                std::chrono::steady_clock::time_point now) {
  SackResult r;
  // §6.2.1 D i): an older cumulative ack than ours is stale; so is one past what we sent.
  if (tsnLess(cumAck, cumAck_) || !tsnLess(cumAck, nextTsn_)) return r;
  const bool fullyUtilized = flight_ >= cwnd_;
  size_t newlyAcked = 0;
  uint32_t highestNewlyAcked = cumAck_;
  bool anyNewlyAcked = false;
  const auto sample = [&](const InFlight& c) {
    if (c.sends == 1) r.rtt = std::chrono::duration_cast<std::chrono::microseconds>(now - c.sentAt);
    else r.rtt.reset();
  };

  r.cumAdvanced = cumAck != cumAck_;
  while (!q_.empty() && tsnLessEq(q_.front().tsn, cumAck)) {
    InFlight& c = q_.front();
    if (!c.gapAcked && !c.retransmit) flight_ -= c.frag.length;
    if (!c.gapAcked) {
      newlyAcked += c.frag.length;
      highestNewlyAcked = c.tsn;
      anyNewlyAcked = true;
      sample(c);
    }
    q_.pop_front();
  }
  cumAck_ = cumAck;

  // Gap Ack Blocks: offsets from the cumulative ack (§3.3.4).
  for (InFlight& c : q_) {
    const uint32_t off = tsnDistance(cumAck, c.tsn);
    bool acked = false;
    for (const GapBlock g : gaps)
      if (off >= g.start && off <= g.end) {
        acked = true;
        break;
      }
    if (acked && !c.gapAcked) {
      c.gapAcked = true;
      if (!c.retransmit) flight_ -= c.frag.length;
      c.retransmit = false;
      newlyAcked += c.frag.length;
      highestNewlyAcked = c.tsn;
      anyNewlyAcked = true;
      sample(c);
    } else if (!acked && c.gapAcked) {
      c.gapAcked = false;  // §6.2.1 D: the peer reneged; count it outstanding again
      flight_ += c.frag.length;
    }
  }

  // §7.2.4: a miss indication for every outstanding TSN below the highest one this SACK newly acknowledged.
  if (anyNewlyAcked) {
    for (InFlight& c : q_) {
      if (!tsnLess(c.tsn, highestNewlyAcked)) break;
      if (c.gapAcked || c.retransmit || c.fastRetransmitted) continue;
      if (++c.misses >= 3) {
        c.retransmit = true;
        c.fastRetransmitted = true;
        flight_ -= c.frag.length;
        r.fastRetransmit = true;
      }
    }
  }
  if (r.fastRetransmit && !fastRecovery_) {
    ssthresh_ = static_cast<uint32_t>(std::max<size_t>(cwnd_ / 2, 4 * mtu_));
    cwnd_ = ssthresh_;
    partialBytesAcked_ = 0;
    fastRecovery_ = true;
    fastRecoveryExit_ = tsnNext(nextTsn_, 0xffffffffu);  // highest TSN sent so far
  }
  if (fastRecovery_ && tsnLessEq(fastRecoveryExit_, cumAck)) fastRecovery_ = false;

  // §7.2.1 / §7.2.2: cwnd grows only on a SACK that advances the cumulative ack, outside Fast Recovery.
  if (r.cumAdvanced && !fastRecovery_) {
    if (cwnd_ <= ssthresh_) {  // slow start, if cwnd was in use
      if (fullyUtilized) cwnd_ += static_cast<uint32_t>(std::min(newlyAcked, mtu_));
    } else {  // congestion avoidance: one MTU per cwnd of acknowledged bytes
      partialBytesAcked_ += static_cast<uint32_t>(newlyAcked);
      if (partialBytesAcked_ >= cwnd_ && fullyUtilized) {
        partialBytesAcked_ -= cwnd_;
        cwnd_ += static_cast<uint32_t>(mtu_);
      } else if (partialBytesAcked_ > cwnd_) {
        partialBytesAcked_ = cwnd_;
      }
    }
  }
  if (q_.empty()) partialBytesAcked_ = 0;
  if (aRwnd) peerRwnd_ = *aRwnd;
  updateRwnd();
  return r;
}

void Retransmitter::onT3Expired() {
  // §7.2.3, then §6.3.3 E3: everything not acknowledged goes again.
  ssthresh_ = static_cast<uint32_t>(std::max<size_t>(cwnd_ / 2, 4 * mtu_));
  cwnd_ = static_cast<uint32_t>(mtu_);
  partialBytesAcked_ = 0;
  fastRecovery_ = false;
  for (InFlight& c : q_) {
    if (c.gapAcked || c.retransmit) continue;
    c.retransmit = true;
    c.misses = 0;
    flight_ -= c.frag.length;
  }
  updateRwnd();
}

}  // namespace wa::sctp
