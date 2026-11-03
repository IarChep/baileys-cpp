#include "sctp/adapters.h"

#include <algorithm>

namespace wa::sctp {
namespace {

// How long a read may block, so that stop() and post() are noticed.
constexpr std::chrono::milliseconds kMaxWait{10};

}  // namespace

SctpTransport::SctpTransport(PacketLink& link, const Options& options, bool dtlsClient)
    : link_(link), mtu_(options.mtu), assoc_(options, {}), mux_(assoc_, dtlsClient) {}

void SctpTransport::connect() {
  post([this] { assoc_.connect(Clock::now()); });
}

void SctpTransport::post(std::function<void()> work) {
  const std::lock_guard lock(postedMutex_);
  posted_.push_back(std::move(work));
}

void SctpTransport::runPosted() {
  std::deque<std::function<void()>> work;
  {
    const std::lock_guard lock(postedMutex_);
    work.swap(posted_);
  }
  for (const auto& f : work) f();
}

bool SctpTransport::flush(Clock::time_point now) {
  Bytes out(mtu_);
  while (const size_t n = assoc_.pollOutbound(out, now))
    if (!link_.write(std::span(out).first(n))) return false;
  return true;
}

bool SctpTransport::runUntil(const std::function<bool()>& done, std::chrono::milliseconds timeout) {
  using std::chrono::duration_cast;
  using std::chrono::milliseconds;
  const auto deadline = Clock::now() + timeout;
  Bytes in(65536);
  while (!stopped_) {
    runPosted();
    auto now = Clock::now();
    if (!flush(now)) return false;
    if (done()) return true;
    if (now >= deadline) return false;

    auto wait = std::min(kMaxWait, duration_cast<milliseconds>(deadline - now) + milliseconds(1));
    if (const auto next = assoc_.nextTimeout())
      wait = std::clamp(duration_cast<milliseconds>(*next - now) + milliseconds(1), milliseconds(0), wait);
    const long n = link_.read(in, wait);
    if (n < 0) return false;
    now = Clock::now();
    if (n > 0) assoc_.handleInbound(std::span(in).first(static_cast<size_t>(n)), now);
    if (const auto next = assoc_.nextTimeout(); next && *next <= now) assoc_.handleTimeout(now);
  }
  return false;
}

}  // namespace wa::sctp
