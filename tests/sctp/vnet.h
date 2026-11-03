#pragma once
// A deterministic virtual network for SCTP tests: two endpoints, a link per
// direction with delay, jitter, loss, duplication, reordering and an MTU,
// all driven on virtual time by one seeded PRNG. The same seed replays the
// same run packet for packet, so a failure under loss is reproducible.
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <queue>
#include <random>
#include <span>
#include <vector>

#include "common.h"

namespace wa::sctp::test {

using Clock = std::chrono::steady_clock;

enum class Side : uint8_t { A, B };
enum class Fate : uint8_t { Delivered, Lost, TooBig, Duplicated };

struct Trace {
  Clock::time_point at;  // when it was sent
  Side from;
  Fate fate;
  Bytes data;
};

// One side of the link. The network calls deliver() with arriving packets,
// fire() at deadline(), and drains outgoing packets after every event.
struct Endpoint {
  virtual ~Endpoint() = default;
  virtual void deliver(std::span<const uint8_t> packet, Clock::time_point now) = 0;
  [[nodiscard]] virtual std::optional<Clock::time_point> deadline() = 0;
  virtual void fire(Clock::time_point now) = 0;
  // Writes the next outgoing packet into `out`; 0 when there is none.
  virtual size_t drain(std::span<uint8_t> out, Clock::time_point now) = 0;
};

class VirtualNet {
 public:
  struct Link {
    std::chrono::microseconds delay{std::chrono::milliseconds(10)};
    std::chrono::microseconds jitter{0};    // uniform in [0, jitter)
    double loss = 0, dup = 0, reorder = 0;  // reordered packets get up to 2x delay extra
    size_t mtu = 1500;
  };

  explicit VirtualNet(uint64_t seed);
  void attach(Side side, Endpoint& endpoint);
  void setLink(Side from, const Link& link);
  void runUntil(Clock::time_point until);
  void runFor(Clock::duration d) { runUntil(now_ + d); }
  [[nodiscard]] Clock::time_point now() const { return now_; }
  [[nodiscard]] const std::vector<Trace>& trace() const { return trace_; }

 private:
  struct InFlight {
    Clock::time_point at;
    uint64_t order;  // FIFO among equal times
    Side to;
    Bytes data;
    bool operator>(const InFlight& o) const { return at != o.at ? at > o.at : order > o.order; }
  };
  void send(Side from, Bytes packet);
  void drainAll();
  Endpoint* endpoint(Side s) { return s == Side::A ? a_ : b_; }

  std::mt19937_64 rng_;
  Clock::time_point now_;
  Endpoint* a_ = nullptr;
  Endpoint* b_ = nullptr;
  Link links_[2];
  std::priority_queue<InFlight, std::vector<InFlight>, std::greater<>> inFlight_;
  uint64_t order_ = 0;
  std::vector<Trace> trace_;
};

// The trace as a pcap file (LINKTYPE_IPV4, a synthetic IPv4 header with
// protocol 132 per packet: A is 10.0.0.1, B 10.0.0.2), so Wireshark and tshark
// dissect it as SCTP without any configuration.
void writePcap(const std::filesystem::path& path, std::span<const Trace> trace);

}  // namespace wa::sctp::test
