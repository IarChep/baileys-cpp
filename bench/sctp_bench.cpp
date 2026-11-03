// src/sctp against usrsctp on identical in-memory workloads: one process, one
// pinned core, no latency on the link, CPU time of the whole run (sender,
// receiver and this harness, which both stacks share). See bench/README.md.
//
//   sctp_bench [--mib N] [--only ours|usrsctp] [--only-workload name]
//   SCTP_BENCH_PROFILE=file: samples the program counter into `file` (SIGPROF).
#include <malloc.h>
#include <sched.h>
#include <signal.h>
#include <sys/time.h>
#include <time.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include "reference/usrsctp_peer.h"
#include "sctp/association.h"

using namespace wa;
using namespace wa::sctp;
using namespace wa::sctp::test;
using namespace std::chrono_literals;

namespace {

double cpuSeconds() {
  timespec t{};
  clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
  return static_cast<double>(t.tv_sec) + 1e-9 * static_cast<double>(t.tv_nsec);
}

// ---------------------------------------------------------------- PC sampler

extern "C" char __executable_start;  // NOLINT: linker symbol
constexpr size_t kMaxSamples = 1 << 22;
uintptr_t* samples = nullptr;
volatile size_t sampleCount = 0;

void onProf(int, siginfo_t*, void* ctx) {
  if (sampleCount < kMaxSamples)
    samples[sampleCount] = static_cast<uintptr_t>(static_cast<ucontext_t*>(ctx)->uc_mcontext.gregs[REG_RIP]),
    sampleCount = sampleCount + 1;
}

void startProfile() {
  if (!std::getenv("SCTP_BENCH_PROFILE")) return;
  samples = static_cast<uintptr_t*>(std::malloc(kMaxSamples * sizeof(uintptr_t)));
  struct sigaction sa{};
  sa.sa_sigaction = onProf;
  sa.sa_flags = SA_SIGINFO | SA_RESTART;
  sigaction(SIGPROF, &sa, nullptr);
  itimerval t{{0, 1000}, {0, 1000}};
  setitimer(ITIMER_PROF, &t, nullptr);
}

void stopProfile() {
  const char* path = std::getenv("SCTP_BENCH_PROFILE");
  if (!path) return;
  itimerval t{};
  setitimer(ITIMER_PROF, &t, nullptr);
  FILE* f = std::fopen(path, "w");
  const auto base = reinterpret_cast<uintptr_t>(&__executable_start);
  for (size_t i = 0; i < sampleCount; ++i) std::fprintf(f, "%zx\n", samples[i] - base);
  std::fclose(f);
}

// ---------------------------------------------------------------- the two stacks

struct Peer {
  virtual ~Peer() = default;
  virtual Endpoint& endpoint() = 0;
  virtual void start() {}
  virtual bool up() = 0;
  virtual bool send(uint16_t stream, const Bytes& m, bool unordered, std::optional<uint16_t> rtx) = 0;
  [[nodiscard]] virtual uint64_t bytes() const = 0;
};

struct OursPeer final : Peer, Endpoint {
  explicit OursPeer(bool client, Clock::time_point start)
      : client_(client),
        start_(start),
        assoc(Options{.maxSendBuffer = 8 * 1024 * 1024},
              Callbacks{.onConnected = [this] { connected = true; },
                        .onMessage = [this](uint16_t, Ppid, std::span<const uint8_t> d) { bytes_ += d.size(); }}) {}
  Endpoint& endpoint() override { return *this; }
  void start() override {
    if (client_) assoc.connect(start_);
  }
  bool up() override { return connected; }
  bool send(uint16_t stream, const Bytes& m, bool unordered, std::optional<uint16_t> rtx) override {
    return assoc.send(stream, Ppid::Binary, m, {.unordered = unordered, .maxRetransmits = rtx}) == Error::None;
  }
  uint64_t bytes() const override { return bytes_; }
  void deliver(std::span<const uint8_t> p, Clock::time_point n) override { assoc.handleInbound(p, n); }
  std::optional<Clock::time_point> deadline() override { return assoc.nextTimeout(); }
  void fire(Clock::time_point n) override { assoc.handleTimeout(n); }
  size_t drain(std::span<uint8_t> o, Clock::time_point n) override { return assoc.pollOutbound(o, n); }

  bool client_;
  Clock::time_point start_;
  bool connected = false;
  uint64_t bytes_ = 0;
  Association assoc;
};

struct UsrPeer final : Peer {
  UsrPeer(bool client, Clock::time_point start)
      : client_(client), e(client ? UsrsctpEndpoint::Role::Client : UsrsctpEndpoint::Role::Server, start) {
    e.countOnly();
  }
  Endpoint& endpoint() override { return e; }
  void start() override {
    if (client_) e.connect();
  }
  bool up() override { return e.established(); }
  bool send(uint16_t stream, const Bytes& m, bool unordered, std::optional<uint16_t> rtx) override {
    return e.send(stream, 53, m, unordered, rtx);
  }
  uint64_t bytes() const override { return e.bytesReceived(); }
  bool client_;
  UsrsctpEndpoint e;
};

// Outside the Link, so that the memory workload does not count it.
std::span<uint8_t> sharedBuffer() {
  static Bytes b(65536);
  return b;
}

// A zero-latency link; `loss` drops packets from one seeded generator.
struct Link {
  Peer& a;
  Peer& b;
  double loss = 0;
  Clock::time_point now;
  std::mt19937_64 rng{1};
  std::span<uint8_t> buf = sharedBuffer();
  uint64_t packets = 0;

  bool lost() { return loss > 0 && std::uniform_real_distribution<double>(0, 1)(rng) < loss; }
  // Like a real transport: each side answers after every datagram it reads,
  // so the receiver's SACKs go out one by one, as usrsctp's do by itself.
  bool forward(Peer& from, Peer& to) {
    const size_t n = from.endpoint().drain(buf, now);
    if (n == 0) return false;
    ++packets;
    if (!lost()) to.endpoint().deliver(std::span(buf).first(n), now);
    return true;
  }
  void pump() {  // until nothing moves at this instant
    for (bool moved = true; moved;) {
      moved = forward(a, b);
      while (forward(b, a)) moved = true;
    }
  }
  void tick(Clock::duration d = 1ms) {
    now += d;
    for (Peer* p : {&a, &b})
      if (const auto t = p->endpoint().deadline(); t && *t <= now) p->endpoint().fire(now);
  }
};

template <class P>
struct Bench {
  Clock::time_point start = Clock::time_point{} + 1h;
  std::unique_ptr<P> a = std::make_unique<P>(true, start), b = std::make_unique<P>(false, start);
  Link link{*a, *b, 0, start};
  Bench() {
    a->start();
    for (int i = 0; i < 5000 && !(a->up() && b->up()); ++i) {
      link.pump();
      link.tick();
    }
    if (!a->up() || !b->up()) {
      std::fprintf(stderr, "no association\n");
      std::exit(1);
    }
  }
};

struct Result {
  double cpu = 0;
  uint64_t messages = 0, bytes = 0, packets = 0;
};

template <class P>
Result bulk(size_t size, uint64_t total, double loss) {
  Bench<P> x;
  x.link.loss = loss;
  const Bytes m(size, 0x42);
  const uint64_t count = total / size;
  uint64_t queued = 0;
  const double t0 = cpuSeconds();
  while (x.b->bytes() < count * size) {
    for (int i = 0; i < 64 && queued < count && x.a->send(0, m, false, std::nullopt); ++i) ++queued;
    x.link.pump();
    x.link.tick();
  }
  return {cpuSeconds() - t0, count, count * size, x.link.packets};
}

template <class P>
Result smallUnordered(uint64_t count) {
  Bench<P> x;
  const Bytes m(64, 0x42);
  uint64_t queued = 0;
  const double t0 = cpuSeconds();
  while (queued < count) {
    for (int i = 0; i < 64 && queued < count && x.a->send(0, m, true, uint16_t{0}); ++i) ++queued;
    x.link.pump();
    x.link.tick();
  }
  for (int i = 0; i < 1000 && x.b->bytes() < count * m.size(); ++i) {
    x.link.pump();
    x.link.tick();
  }
  return {cpuSeconds() - t0, count, x.b->bytes(), x.link.packets};
}

template <class P>
Result pingPong(uint64_t rounds) {
  Bench<P> x;
  const Bytes m(100, 0x42);
  const double t0 = cpuSeconds();
  for (uint64_t i = 0; i < rounds; ++i) {
    if (!x.a->send(0, m, false, std::nullopt)) std::abort();
    while (x.b->bytes() < (i + 1) * m.size()) {
      x.link.pump();
      if (x.b->bytes() < (i + 1) * m.size()) x.link.tick();
    }
    if (!x.b->send(0, m, false, std::nullopt)) std::abort();
    while (x.a->bytes() < (i + 1) * m.size()) {
      x.link.pump();
      if (x.a->bytes() < (i + 1) * m.size()) x.link.tick();
    }
  }
  return {cpuSeconds() - t0, rounds, 2 * rounds * m.size(), x.link.packets};
}

size_t heapInUse() { return mallinfo2().uordblks; }

template <class P>
std::pair<size_t, size_t> memory() {
  { Bench<P> warm; }  // stack-wide allocations (usrsctp_init) don't count
  const size_t before = heapInUse();
  auto x = std::make_unique<Bench<P>>();
  x->link.pump();
  const size_t idle = heapInUse() - before;
  const Bytes m(1024, 0x42);
  const size_t b1 = heapInUse();
  size_t held = 0;
  for (int i = 0; i < 1000; ++i) held += x->a->send(0, m, false, std::nullopt);  // queued, not delivered
  if (held != 1000) std::fprintf(stderr, "only %zu of 1000 accepted\n", held);
  const size_t inflight = (heapInUse() - b1) * 1000 / std::max<size_t>(held, 1);
  return {idle / 2, inflight};
}

void row(const char* stack, const char* name, const Result& r) {
  std::printf("%-8s %-22s %8.2f s  %9.1f MB/s  %9.0f ns/msg  %10.0f msg/s  %6.2f pkt/msg\n", stack, name, r.cpu,
              static_cast<double>(r.bytes) / 1e6 / r.cpu, r.cpu * 1e9 / static_cast<double>(r.messages),
              static_cast<double>(r.messages) / r.cpu,
              static_cast<double>(r.packets) / static_cast<double>(r.messages));
  std::fflush(stdout);
}

template <class P>
void all(const char* stack, uint64_t mib, const std::string& only) {
  const uint64_t total = mib * 1024 * 1024;
  const auto want = [&](const char* n) { return only.empty() || only == n; };
  if (want("bulk1k")) row(stack, "bulk 1 KiB", bulk<P>(1024, total, 0));
  if (want("bulk16k")) row(stack, "bulk 16 KiB", bulk<P>(16 * 1024, total, 0));
  if (want("small")) row(stack, "64 B unordered rtx 0", smallUnordered<P>(total / 256));
  if (want("pingpong")) row(stack, "ping-pong 100 B", pingPong<P>(total / 2048));
  if (want("loss1k")) row(stack, "bulk 1 KiB, 1 % loss", bulk<P>(1024, total / 4, 0.01));
  if (want("loss16k")) row(stack, "bulk 16 KiB, 1 % loss", bulk<P>(16 * 1024, total / 4, 0.01));
  if (want("memory")) {
    const auto [idle, inflight] = memory<P>();
    std::printf("%-8s memory: %zu bytes per idle association, %zu bytes per 1000 queued 1 KiB messages\n", stack, idle,
                inflight);
  }
}

}  // namespace

int main(int argc, char** argv) {
  uint64_t mib = 256;
  std::string onlyStack, onlyWorkload;
  for (int i = 1; i + 1 < argc; i += 2) {
    const std::string k = argv[i];
    if (k == "--mib") mib = std::strtoull(argv[i + 1], nullptr, 10);
    if (k == "--only") onlyStack = argv[i + 1];
    if (k == "--only-workload") onlyWorkload = argv[i + 1];
  }
  cpu_set_t cpus;
  CPU_ZERO(&cpus);
  CPU_SET(2, &cpus);
  if (sched_setaffinity(0, sizeof cpus, &cpus) != 0) std::perror("pinning");
  startProfile();
  if (onlyStack != "usrsctp") all<OursPeer>("ours", mib, onlyWorkload);
  if (onlyStack != "ours") all<UsrPeer>("usrsctp", mib, onlyWorkload);
  stopProfile();
}
