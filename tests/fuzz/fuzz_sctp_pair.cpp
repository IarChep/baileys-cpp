// Fuzz target: two sctp::Associations over a link the fuzzer controls -
// which packet is delivered, dropped, duplicated or reordered, when time
// moves, what each side sends (reliable or PR-SCTP), when a stream is reset.
// Then the link heals. Invariants: no message is delivered twice or out of
// its stream's order; once healed, every reliable message arrives (unless the
// association aborted, e.g. retransmissions exhausted).
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <map>
#include <vector>

#include "sctp/association.h"

using namespace wa::sctp;

namespace {

struct Reader {
  const uint8_t* p;
  size_t n;
  uint8_t u8() {
    if (n == 0) return 0;
    --n;
    return *p++;
  }
};

struct Side {
  Association assoc;
  std::deque<wa::Bytes> toPeer;
  // Per (stream, unordered): whether message #i must arrive (sent), the numbers received.
  std::map<std::pair<uint16_t, bool>, std::vector<bool>> sent;
  std::map<std::pair<uint16_t, bool>, std::vector<uint32_t>> received;
  bool aborted = false;

  explicit Side(const Options& o)
      : assoc(o, Callbacks{.onMessage =
                               [this](uint16_t stream, Ppid, std::span<const uint8_t> d) {
                                 // payload: [unordered, seq x4, filler...]
                                 if (d.size() < 5) std::abort();
                                 const uint32_t seq =
                                     uint32_t{d[1]} << 24 | uint32_t{d[2]} << 16 | uint32_t{d[3]} << 8 | d[4];
                                 received[{stream, d[0] != 0}].push_back(seq);
                               },
                           .onAborted = [this](Error, std::string_view) { aborted = true; }}) {}

  void send(Reader& r) {
    const uint16_t stream = r.u8() % 4;
    const bool unordered = r.u8() & 1;
    const size_t size = 5 + size_t{r.u8()} * 40;  // up to ~10 KiB: fragments at MTU 1200
    SendOptions opts{.unordered = unordered};
    switch (r.u8() % 4) {  // reliability: RFC 7496 retransmission limit, RFC 3758 lifetime
      case 1: opts.maxRetransmits = 0; break;
      case 2: opts.maxRetransmits = 1; break;
      case 3: opts.lifetime = std::chrono::milliseconds(r.u8() * 4); break;
      default: break;
    }
    auto& seqs = sent[{stream, unordered}];
    const auto seq = static_cast<uint32_t>(seqs.size());
    wa::Bytes d(size, 0x5a);
    d[0] = unordered;
    for (int i = 0; i < 4; ++i) d[1 + static_cast<size_t>(i)] = static_cast<uint8_t>(seq >> (24 - 8 * i));
    if (assoc.send(stream, Ppid::Binary, d, opts) == Error::None)
      seqs.push_back(!opts.maxRetransmits && !opts.lifetime);
  }

  void drain(Clock::time_point now) {
    wa::Bytes buf(1200);
    while (const size_t n = assoc.pollOutbound(buf, now)) toPeer.emplace_back(buf.begin(), buf.begin() + n);
  }
};

// Everything received was sent, at most once; ordered streams in increasing order
// (abandoned PR-SCTP messages may be missing). Complete: every reliable one arrived.
void check(const Side& tx, const Side& rx, bool complete) {
  for (const auto& [key, got] : rx.received) {
    const auto it = tx.sent.find(key);
    if (it == tx.sent.end()) std::abort();
    std::vector<bool> seen(it->second.size());
    for (size_t i = 0; i < got.size(); ++i) {
      if (got[i] >= seen.size() || seen[got[i]]) std::abort();
      if (!key.second && i > 0 && got[i] < got[i - 1]) std::abort();
      seen[got[i]] = true;
    }
  }
  if (!complete) return;
  for (const auto& [key, reliable] : tx.sent) {
    const auto it = rx.received.find(key);
    std::vector<bool> seen(reliable.size());
    if (it != rx.received.end())
      for (const uint32_t s : it->second) seen[s] = true;
    for (size_t i = 0; i < reliable.size(); ++i)
      if (reliable[i] && !seen[i]) std::abort();
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  Options o;
  o.rtoMin = std::chrono::milliseconds(50);
  o.rtoInitial = std::chrono::milliseconds(200);
  o.rtoMax = std::chrono::milliseconds(2000);
  o.maxRetransmissions = 1000;  // the fuzzer may drop a lot; don't let it end the run that way
  o.maxInitRetransmissions = 1000;
  Side a(o), b(o);
  Clock::time_point now = Clock::time_point{} + std::chrono::hours(1);
  a.assoc.connect(now);
  Reader r{data, size};
  const auto deliver = [&](Side& from, Side& to, bool dup) {
    if (from.toPeer.empty()) return;
    to.assoc.handleInbound(from.toPeer.front(), now);
    if (!dup) from.toPeer.pop_front();
  };
  for (int steps = 0; r.n > 0 && steps < 400; ++steps) {
    a.drain(now);
    b.drain(now);
    switch (r.u8() % 11) {
      case 0: a.send(r); break;
      case 1: b.send(r); break;
      case 2:
        now += std::chrono::milliseconds(r.u8() * 4);
        a.assoc.handleTimeout(now);
        b.assoc.handleTimeout(now);
        break;
      case 3: deliver(a, b, false); break;
      case 4: deliver(b, a, false); break;
      case 5:
        if (!a.toPeer.empty()) a.toPeer.pop_front();
        break;
      case 6:
        if (!b.toPeer.empty()) b.toPeer.pop_front();
        break;
      case 7: {  // duplicate
        // Not back to the sender: a reflected own packet is an on-path attacker, who could
        // forge an ABORT anyway (SCTP without AUTH does not defend against one; over DTLS
        // reflection cannot happen). Sctp.ReflectedHandshakeIgnored covers the cheap part.
        const bool fromA = r.u8() & 1;
        deliver(fromA ? a : b, fromA ? b : a, true);
        break;
      }
      case 8:
        if (a.toPeer.size() >= 2) std::swap(a.toPeer[0], a.toPeer[1]);
        break;
      case 9:
        if (b.toPeer.size() >= 2) std::swap(b.toPeer[0], b.toPeer[1]);
        break;
      case 10: {  // RFC 6525 stream reset
        Side& s = r.u8() & 1 ? a : b;
        const uint16_t stream = r.u8() % 4;
        (void)s.assoc.resetStreams({&stream, 1});
        break;
      }
    }
    check(a, b, false);
    check(b, a, false);
  }
  // Heal: a perfect link for 5 virtual minutes (RTO.Max is 2 s here).
  const auto deadline = now + std::chrono::minutes(5);
  while (now < deadline) {
    a.drain(now);
    b.drain(now);
    while (!a.toPeer.empty() || !b.toPeer.empty()) {
      deliver(a, b, false);
      deliver(b, a, false);
      a.drain(now);
      b.drain(now);
    }
    std::optional<Clock::time_point> next = a.assoc.nextTimeout();
    if (const auto t = b.assoc.nextTimeout(); t && (!next || *t < *next)) next = t;
    if (!next) break;
    now = std::max(now, *next);
    a.assoc.handleTimeout(now);
    b.assoc.handleTimeout(now);
  }
  const bool up = a.assoc.state() == State::Established && b.assoc.state() == State::Established;
  check(a, b, up && !a.aborted && !b.aborted);
  check(b, a, up && !a.aborted && !b.aborted);
  return 0;
}
