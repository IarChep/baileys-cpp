#include "vnet.h"

#include <fstream>

namespace wa::sctp::test {

VirtualNet::VirtualNet(uint64_t seed) : rng_(seed), now_(Clock::time_point{} + std::chrono::hours(1)) {}

void VirtualNet::attach(Side side, Endpoint& endpoint) { (side == Side::A ? a_ : b_) = &endpoint; }

void VirtualNet::setLink(Side from, const Link& link) { links_[static_cast<int>(from)] = link; }

void VirtualNet::send(Side from, Bytes packet) {
  const Link& link = links_[static_cast<int>(from)];
  const Side to = from == Side::A ? Side::B : Side::A;
  std::uniform_real_distribution<double> unit(0.0, 1.0);
  auto delayOf = [&] {
    auto d = link.delay;
    if (link.jitter.count() > 0)
      d += std::chrono::microseconds(static_cast<int64_t>(unit(rng_) * static_cast<double>(link.jitter.count())));
    if (link.reorder > 0 && unit(rng_) < link.reorder)
      d += std::chrono::microseconds(static_cast<int64_t>(unit(rng_) * 2.0 * static_cast<double>(link.delay.count())));
    return d;
  };
  Fate fate = Fate::Delivered;
  if (packet.size() > link.mtu) {
    fate = Fate::TooBig;
  } else if (link.loss > 0 && unit(rng_) < link.loss) {
    fate = Fate::Lost;
  } else {
    if (link.dup > 0 && unit(rng_) < link.dup) {
      fate = Fate::Duplicated;
      inFlight_.push({now_ + delayOf(), order_++, to, packet});
    }
    inFlight_.push({now_ + delayOf(), order_++, to, packet});
  }
  trace_.push_back({now_, from, fate, std::move(packet)});
}

void VirtualNet::drainAll() {
  Bytes buf(65536);
  for (bool any = true; any;) {
    any = false;
    for (Side s : {Side::A, Side::B}) {
      Endpoint* e = endpoint(s);
      if (!e) continue;
      while (const size_t n = e->drain(buf, now_)) {
        send(s, Bytes(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n)));
        any = true;
      }
    }
  }
}

void VirtualNet::runUntil(Clock::time_point until) {
  drainAll();
  for (;;) {
    std::optional<Clock::time_point> next;
    if (!inFlight_.empty()) next = inFlight_.top().at;
    for (Side s : {Side::A, Side::B})
      if (Endpoint* e = endpoint(s))
        if (auto d = e->deadline(); d && (!next || *d < *next)) next = std::max(*d, now_);
    if (!next || *next > until) break;
    now_ = *next;
    while (!inFlight_.empty() && inFlight_.top().at <= now_) {
      InFlight p = inFlight_.top();
      inFlight_.pop();
      if (Endpoint* e = endpoint(p.to)) e->deliver(p.data, now_);
      drainAll();
    }
    for (Side s : {Side::A, Side::B})
      if (Endpoint* e = endpoint(s))
        if (auto d = e->deadline(); d && *d <= now_) e->fire(now_);
    drainAll();
  }
  now_ = std::max(now_, until);
}

void writePcap(const std::filesystem::path& path, std::span<const Trace> trace) {
  std::ofstream out(path, std::ios::binary);
  auto u32 = [&](uint32_t v) { out.write(reinterpret_cast<const char*>(&v), 4); };
  auto u16 = [&](uint16_t v) { out.write(reinterpret_cast<const char*>(&v), 2); };
  u32(0xa1b2c3d4);  // native-endian microsecond pcap
  u16(2);
  u16(4);
  u32(0);
  u32(0);
  u32(65535);
  u32(228);  // LINKTYPE_IPV4
  for (const Trace& t : trace) {
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(t.at.time_since_epoch()).count();
    const size_t len = 20 + t.data.size();
    u32(static_cast<uint32_t>(us / 1000000));
    u32(static_cast<uint32_t>(us % 1000000));
    u32(static_cast<uint32_t>(len));
    u32(static_cast<uint32_t>(len));
    const uint8_t src = t.from == Side::A ? 1 : 2, dst = t.from == Side::A ? 2 : 1;
    uint8_t ip[20] = {0x45,
                      0,
                      static_cast<uint8_t>(len >> 8),
                      static_cast<uint8_t>(len),
                      0,
                      0,
                      0x40,
                      0,
                      64,
                      132,
                      0,
                      0,
                      10,
                      0,
                      0,
                      src,
                      10,
                      0,
                      0,
                      dst};
    uint32_t sum = 0;
    for (int i = 0; i < 20; i += 2) sum += static_cast<uint32_t>(ip[i] << 8 | ip[i + 1]);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    ip[10] = static_cast<uint8_t>(~sum >> 8);
    ip[11] = static_cast<uint8_t>(~sum);
    out.write(reinterpret_cast<const char*>(ip), 20);
    out.write(reinterpret_cast<const char*>(t.data.data()), static_cast<std::streamsize>(t.data.size()));
  }
}

}  // namespace wa::sctp::test
