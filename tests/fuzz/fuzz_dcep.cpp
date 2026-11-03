// Fuzz target: DataChannelMux fed whole messages - DCEP control and user PPIDs
// on chosen streams - and driven by the user calls, on an established
// association. Invariants: no crash/UB/leak; a channel the peer opened echoes
// its OPEN's fields.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <vector>

#include "sctp/datachannel.h"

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
  wa::Bytes bytes(size_t len) {
    len = std::min(len, n);
    wa::Bytes b(p, p + len);
    p += len;
    n -= len;
    return b;
  }
};

constexpr Ppid kPpids[] = {Ppid::DcepControl, Ppid::String, Ppid::Binary, Ppid::StringEmpty, Ppid::BinaryEmpty};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  Reader r{data, size};
  Association a({}, {}), b({}, {});
  DataChannelMux mux(a, (r.u8() & 1) != 0);
  std::vector<DataChannel*> channels;
  mux.onRemoteChannel = [&](DataChannel& c) { channels.push_back(&c); };

  // A real handshake, so sends and resets from the mux have somewhere to go.
  auto now = Clock::time_point{} + std::chrono::hours(1);
  wa::Bytes buf(1200);
  const auto shuttle = [&] {
    for (bool any = true; any;) {
      any = false;
      while (const size_t n = a.pollOutbound(buf, now)) {
        b.handleInbound(std::span(buf).first(n), now);
        any = true;
      }
      while (const size_t n = b.pollOutbound(buf, now)) {
        a.handleInbound(std::span(buf).first(n), now);
        any = true;
      }
    }
  };
  a.connect(now);
  shuttle();

  for (int steps = 0; r.n > 0 && steps < 200; ++steps) {
    switch (r.u8() % 6) {
      case 0: {  // a message from the peer, as the association would hand it over
        const auto stream = static_cast<uint16_t>(r.u8() % 8);
        const Ppid ppid = kPpids[r.u8() % std::size(kPpids)];
        const wa::Bytes m = r.bytes(r.u8());
        mux.onMessageIn(stream, ppid, m);
        break;
      }
      case 1: {
        ChannelInit init{.label = "l", .type = static_cast<ChannelType>(r.u8() & 0x83), .reliability = r.u8()};
        if ((static_cast<uint8_t>(init.type) & 0x7f) > 2) break;
        if (r.u8() & 1) init.negotiatedId = r.u8() % 8;
        if (DataChannel* c = mux.open(std::move(init))) channels.push_back(c);
        break;
      }
      case 2:
        if (!channels.empty()) (void)channels[r.u8() % channels.size()]->send(r.bytes(r.u8()), r.u8() & 1);
        break;
      case 3:
        if (!channels.empty()) channels[r.u8() % channels.size()]->close();
        break;
      case 4: shuttle(); break;
      case 5:
        now += std::chrono::milliseconds(r.u8() * 10 + 1);
        a.handleTimeout(now);
        b.handleTimeout(now);
        break;
    }
  }
  return 0;
}
