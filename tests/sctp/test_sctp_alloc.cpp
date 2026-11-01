// Steady state allocates nothing: after warm-up, messages through two
// associations never reach the heap. Its own binary, for the global operator
// new, and not built under sanitizers, which replace it.
#include <gtest/gtest.h>

#include <cstdlib>
#include <new>

#include "sctp/association.h"

static long allocations = 0;

void* operator new(size_t n) {
  ++allocations;
  if (void* p = std::malloc(n ? n : 1)) return p;
  throw std::bad_alloc();
}
void* operator new[](size_t n) { return operator new(n); }
void* operator new(size_t n, std::align_val_t a) {
  ++allocations;
  void* p = nullptr;
  if (posix_memalign(&p, static_cast<size_t>(a), n ? n : 1) != 0) throw std::bad_alloc();
  return p;
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, size_t) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete[](void* p, size_t) noexcept { std::free(p); }
void operator delete(void* p, std::align_val_t) noexcept { std::free(p); }
void operator delete(void* p, size_t, std::align_val_t) noexcept { std::free(p); }

using namespace wa;
using namespace wa::sctp;
using namespace std::chrono_literals;

namespace {

// Two associations over a lossless link that uses no heap of its own.
struct Link {
  Association a, b;
  Clock::time_point now = Clock::time_point{} + 1h;
  uint64_t delivered = 0;
  std::array<uint8_t, 2048> buf{};

  Link()
      : a({}, {}), b({}, Callbacks{.onMessage = [this](uint16_t, Ppid, std::span<const uint8_t>) { ++delivered; }}) {}
  void pump() {
    for (bool moved = true; moved;) {
      moved = false;
      if (const size_t n = a.pollOutbound(buf, now)) {
        b.handleInbound(std::span(buf).first(n), now);
        moved = true;
      }
      while (const size_t n = b.pollOutbound(buf, now)) {
        a.handleInbound(std::span(buf).first(n), now);
        moved = true;
      }
    }
    now += 1ms;
    a.handleTimeout(now);
    b.handleTimeout(now);
  }
};

long allocationsFor(size_t messageSize, SendOptions options, uint64_t count = 100000) {
  Link l;
  l.a.connect(l.now);
  for (int i = 0; i < 10; ++i) l.pump();
  EXPECT_EQ(l.a.state(), State::Established);
  std::vector<uint8_t> m(messageSize, 7);
  uint64_t sent = 0;
  const auto run = [&](uint64_t count) {
    const uint64_t target = sent + count;
    while (l.delivered < target) {
      for (int i = 0; i < 32 && sent < target && l.a.send(1, Ppid::Binary, m, options) == Error::None; ++i) ++sent;
      l.pump();
    }
  };
  run(count / 5);  // warm-up: pools and windows reach their size
  const long before = allocations;
  run(count);
  return allocations - before;
}

}  // namespace

TEST(Sctp, SteadyStateAllocatesNothing) {
  EXPECT_EQ(allocationsFor(100, {}), 0);
  EXPECT_EQ(allocationsFor(1000, {.unordered = true}), 0);
}

TEST(Sctp, SteadyStateAllocatesNothingFragmented) {
  EXPECT_EQ(allocationsFor(16 * 1024, {}, 5000), 0);  // 22 fragments each; Debug pools are slow
}
