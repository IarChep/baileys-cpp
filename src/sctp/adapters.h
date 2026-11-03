#pragma once
// Drives an Association and its data channels over any datagram link (a DTLS
// record layer, UDP, a test pipe) on the thread that calls runUntil(). The
// stack below stays single-threaded: every callback runs on that thread, and
// other threads reach it only through post() and stop().
#include <atomic>
#include <chrono>
#include <deque>
#include <functional>
#include <mutex>
#include <span>

#include "sctp/association.h"
#include "sctp/datachannel.h"

namespace wa::sctp {

// One SCTP packet per datagram.
struct PacketLink {
  virtual ~PacketLink() = default;
  virtual bool write(std::span<const uint8_t> packet) = 0;  // false: the link is dead
  // Waits up to `wait` for a packet. Its size, 0 when none came, < 0 when the link is dead.
  virtual long read(std::span<uint8_t> out, std::chrono::milliseconds wait) = 0;
};

class SctpTransport {
 public:
  SctpTransport(PacketLink& link, const Options& options, bool dtlsClient);

  [[nodiscard]] Association& association() noexcept { return assoc_; }
  [[nodiscard]] DataChannelMux& mux() noexcept { return mux_; }

  void connect();  // the active side: sends INIT from the run loop

  // Runs until done() (true), or the timeout, stop() or a dead link (false).
  // done() is evaluated on this thread, after every event.
  bool runUntil(const std::function<bool()>& done, std::chrono::milliseconds timeout);

  // Any thread. Runs `work` on the run loop's thread, in order.
  void post(std::function<void()> work);
  // Any thread. Ends runUntil(), now and for good. Join it before destroying this.
  void stop() noexcept { stopped_ = true; }

 private:
  void runPosted();
  bool flush(Clock::time_point now);  // false: the link is dead

  PacketLink& link_;
  size_t mtu_;
  Association assoc_;
  DataChannelMux mux_;
  std::mutex postedMutex_;
  std::deque<std::function<void()>> posted_;
  std::atomic<bool> stopped_{false};
};

}  // namespace wa::sctp
