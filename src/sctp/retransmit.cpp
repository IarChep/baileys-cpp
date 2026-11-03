#include "sctp/retransmit.h"

#include <algorithm>
#include <utility>

#include "sctp/tsn.h"

namespace wa::sctp {

void Retransmitter::reset(uint32_t initialTsn, uint32_t peerRwnd, size_t mtu) {
  q_.clear();
  marked_ = 0;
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
  abandoned_.clear();
}

bool Retransmitter::pastPolicy(const InFlight& c, std::chrono::steady_clock::time_point now) const {
  if (!prsctp_) return false;
  const OutMessage& m = *c.frag.msg;
  // RFC 7496 §4.1: retransmitted maxRetransmits times already; §4.2 (RFC 3758): lifetime over.
  return (m.maxRetransmits && c.sends > *m.maxRetransmits) || (m.expiresAt && *m.expiresAt <= now);
}

void Retransmitter::abandon(const OutMessage* m) {
  bool any = false;
  for (InFlight& c : q_) {
    if (c.frag.msg.get() != m || c.abandoned) continue;
    if (!c.gapAcked && !c.retransmit) flight_ -= c.frag.length;
    if (c.retransmit) --marked_;
    c.retransmit = false;
    c.abandoned = true;
    if (!any) abandoned_.push_back(c.frag.msg);
    any = true;
  }
  updateRwnd();
}

void Retransmitter::addAbandoned(uint32_t tsn, Fragment placeholder) {
  q_.push_back(InFlight{.tsn = tsn, .frag = std::move(placeholder), .abandoned = true, .sends = 0});
}

std::vector<std::shared_ptr<const OutMessage>> Retransmitter::takeAbandoned() { return std::exchange(abandoned_, {}); }

void Retransmitter::markLost(InFlight& c, std::chrono::steady_clock::time_point now) {
  if (pastPolicy(c, now)) {
    abandon(c.frag.msg.get());
    return;
  }
  c.retransmit = true;
  ++marked_;
  flight_ -= c.frag.length;
}

std::optional<Retransmitter::Forward> Retransmitter::forwardTsn(bool idata) const {
  // C1, C2: the Advanced.Peer.Ack.Point moves over abandoned chunks right after the cumulative ack.
  uint32_t point = cumAck_;
  for (const InFlight& c : q_) {
    if (!c.abandoned || c.tsn != tsnNext(point)) break;
    point = c.tsn;
  }
  if (point == cumAck_) return std::nullopt;
  Forward f{point, {}};
  for (const InFlight& c : q_) {
    if (tsnLess(point, c.tsn)) break;
    const OutMessage& m = *c.frag.msg;
    if (!idata && m.unordered) continue;  // FORWARD-TSN lists ordered streams only
    const auto same = std::ranges::find_if(f.skipped, [&](const Skipped& s) {
      return s.stream == m.stream && s.unordered == m.unordered && (!idata || s.seq == m.seq);
    });
    if (same == f.skipped.end()) f.skipped.push_back({m.stream, m.unordered, m.seq});
    else if (!idata) same->seq = m.seq;  // TSN order = SSN order within a stream: the last one is the highest
  }
  return f;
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

bool Retransmitter::hasInFlight(uint16_t stream) const noexcept {
  return std::ranges::any_of(q_, [stream](const InFlight& c) { return c.frag.msg->stream == stream; });
}

InFlight* Retransmitter::nextRetransmit() noexcept {
  if (marked_ == 0) return nullptr;  // called for every packet
  for (InFlight& c : q_)
    if (c.retransmit) return &c;
  return nullptr;
}

void Retransmitter::retransmitted(InFlight& c, std::chrono::steady_clock::time_point now) {
  c.retransmit = false;
  --marked_;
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
    if (!c.gapAcked && !c.retransmit && !c.abandoned) flight_ -= c.frag.length;
    if (c.retransmit) --marked_;
    if (!c.gapAcked && !c.abandoned) {
      newlyAcked += c.frag.length;
      highestNewlyAcked = c.tsn;
      anyNewlyAcked = true;
      sample(c);
    }
    q_.pop_front();
  }
  cumAck_ = cumAck;

  // Gap Ack Blocks: offsets from the cumulative ack (§3.3.4).
  // Blocks come in ascending order (§3.3.4), as q_ does: one walk over both. Out-of-order
  // blocks only go unused, and a hostile SACK costs no more than an honest one.
  auto gap = gaps.begin();
  const auto gapsEnd = gaps.end();
  for (InFlight& c : q_) {
    if (c.abandoned) continue;
    const uint32_t off = tsnDistance(cumAck, c.tsn);
    while (gap != gapsEnd && (*gap).end < off) ++gap;
    const bool acked = gap != gapsEnd && off >= (*gap).start;
    if (acked && !c.gapAcked) {
      c.gapAcked = true;
      if (!c.retransmit) flight_ -= c.frag.length;
      if (c.retransmit) --marked_;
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
      if (c.gapAcked || c.retransmit || c.fastRetransmitted || c.abandoned) continue;
      if (++c.misses >= 3) {
        c.fastRetransmitted = true;
        markLost(c, now);
        r.fastRetransmit = r.fastRetransmit || c.retransmit;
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

void Retransmitter::onT3Expired(std::chrono::steady_clock::time_point now) {
  // §7.2.3, then §6.3.3 E3: everything not acknowledged goes again.
  ssthresh_ = static_cast<uint32_t>(std::max<size_t>(cwnd_ / 2, 4 * mtu_));
  cwnd_ = static_cast<uint32_t>(mtu_);
  partialBytesAcked_ = 0;
  fastRecovery_ = false;
  for (InFlight& c : q_) {
    if (c.gapAcked || c.retransmit || c.abandoned) continue;
    c.misses = 0;
    markLost(c, now);
  }
  updateRwnd();
}

}  // namespace wa::sctp
