#pragma once
// The retransmission timeout (RFC 9260 §6.3.1): SRTT / RTTVAR from RTT
// samples (alpha = 1/8, beta = 1/4), clamped to [RTO.Min, RTO.Max], doubled
// on T3 expiry (§6.3.3 E2). Callers apply Karn's rule: no samples from
// retransmitted chunks.
#include <algorithm>
#include <chrono>

namespace wa::sctp {

class RtoEstimator {
 public:
  using us = std::chrono::microseconds;

  RtoEstimator(us initial, us min, us max) : min_(min), max_(max), rto_(std::clamp(initial, min, max)) {}

  void sample(us r) noexcept {
    r = std::max(r, us(0));
    if (!measured_) {  // C2
      srtt_ = r;
      rttvar_ = r / 2;
      measured_ = true;
    } else {  // C3: RTTVAR first, with the old SRTT
      rttvar_ = (3 * rttvar_ + (srtt_ > r ? srtt_ - r : r - srtt_)) / 4;
      srtt_ = (7 * srtt_ + r) / 8;
    }
    // C4 (G, the clock granularity, is 1 µs here); C6, C7.
    rto_ = std::clamp(srtt_ + std::max(us(1), 4 * rttvar_), min_, max_);
  }
  void backoff() noexcept { rto_ = std::min(2 * rto_, max_); }

  [[nodiscard]] us rto() const noexcept { return rto_; }
  [[nodiscard]] us srtt() const noexcept { return srtt_; }
  [[nodiscard]] us rttvar() const noexcept { return rttvar_; }
  [[nodiscard]] bool measured() const noexcept { return measured_; }

 private:
  us min_, max_, rto_;
  us srtt_{0}, rttvar_{0};
  bool measured_ = false;
};

}  // namespace wa::sctp
