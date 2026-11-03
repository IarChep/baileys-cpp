// Fuzz target: one sctp::Association driven by a byte program - inbound
// packets (raw, or built from chunk templates with the right tags so they get
// past verification), its own cookie echoed back, timer advances, and the
// user calls. Invariants: no crash/UB/leak (sanitizers), every packet it
// sends parses with a valid CRC and fits the MTU, no timer stays due after handleTimeout().
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <vector>

#include "sctp/association.h"
#include "sctp/crc32c.h"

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
  uint16_t u16() { return static_cast<uint16_t>(u8() << 8 | u8()); }
  uint32_t u32() { return uint32_t{u16()} << 16 | u16(); }
  wa::Bytes bytes(size_t len) {
    len = std::min(len, n);
    wa::Bytes b(p, p + len);
    p += len;
    n -= len;
    return b;
  }
};

constexpr ChunkType kTemplates[] = {ChunkType::Data,
                                    ChunkType::Init,
                                    ChunkType::InitAck,
                                    ChunkType::Sack,
                                    ChunkType::Heartbeat,
                                    ChunkType::HeartbeatAck,
                                    ChunkType::Abort,
                                    ChunkType::Shutdown,
                                    ChunkType::ShutdownAck,
                                    ChunkType::Error,
                                    ChunkType::CookieEcho,
                                    ChunkType::CookieAck,
                                    ChunkType::ShutdownComplete,
                                    ChunkType::IData,
                                    ChunkType::ReConfig,
                                    ChunkType::ForwardTsn,
                                    ChunkType::IForwardTsn};

struct Harness {
  Options opt;
  Clock::time_point now = Clock::time_point{} + std::chrono::hours(1);
  Association assoc{opt, {}};
  uint32_t ourTag = 0, initAckTag = 0, peerTag = 0;
  wa::Bytes cookie;

  void inject(uint32_t vtag, const std::vector<std::pair<ChunkType, wa::Bytes>>& chunks, uint8_t flags = 0) {
    PacketBuilder b(opt.remotePort, opt.localPort, vtag);
    for (const auto& [type, value] : chunks) b.addRaw(type, flags, value);
    assoc.handleInbound(b.finish(), now);
  }

  void drain() {
    wa::Bytes buf(opt.mtu);
    while (const size_t n = assoc.pollOutbound(buf, now)) {
      if (n > opt.mtu) std::abort();
      const auto p = PacketView::parse(std::span(buf).first(n), true);
      if (!p) std::abort();
      for (const ChunkView& c : p->chunks()) {
        if (c.type != ChunkType::Init && c.type != ChunkType::InitAck) continue;
        const auto v = InitChunkView::parse(c);
        if (!v) std::abort();
        if (c.type == ChunkType::Init) ourTag = v->initiateTag;
        if (c.type != ChunkType::InitAck) continue;
        initAckTag = v->initiateTag;
        for (const ParamView& prm : v->params)
          if (prm.type == kParamStateCookie) cookie.assign(prm.value.begin(), prm.value.end());
      }
    }
  }

  void step(Reader& r) {
    switch (r.u8() % 8) {
      case 0: assoc.connect(now); break;
      case 1:
        now += std::chrono::milliseconds(10 * r.u8() + 1);
        assoc.handleTimeout(now);
        if (const auto t = assoc.nextTimeout(); t && *t <= now) std::abort();  // a due timer did not fire
        break;
      case 2: assoc.shutdown(now); break;
      case 3: assoc.abort("fuzz", now); break;
      case 4: {  // a raw packet, CRC fixed so the parser lets it through
        wa::Bytes p = r.bytes(r.u16() % 1500);
        if (p.size() >= 12) {
          p[8] = p[9] = p[10] = p[11] = 0;
          const uint32_t crc = crc32c(p);
          for (int i = 0; i < 4; ++i) p[8 + static_cast<size_t>(i)] = static_cast<uint8_t>(crc >> (8 * i));
        }
        assoc.handleInbound(p, now);
        break;
      }
      case 5: {  // our cookie back, maybe with a chunk bundled
        std::vector<std::pair<ChunkType, wa::Bytes>> chunks{{ChunkType::CookieEcho, cookie}};
        if (r.u8() & 1) chunks.emplace_back(kTemplates[r.u8() % std::size(kTemplates)], r.bytes(r.u8()));
        ourTag = initAckTag;
        inject(initAckTag, chunks);
        break;
      }
      case 6: {  // one chunk of a known type, fuzzed flags and value, with a chosen tag
        const ChunkType type = kTemplates[r.u8() % std::size(kTemplates)];
        const uint8_t flags = r.u8();
        const uint8_t tagChoice = r.u8();
        wa::Bytes value = r.bytes(r.u8());
        const uint32_t tags[] = {ourTag, peerTag, 0, r.u32()};
        inject(tags[tagChoice % 4], {{type, std::move(value)}}, flags);
        break;
      }
      case 7: {  // INIT or INIT ACK with fuzzed fields and parameter bytes
        const bool ack = r.u8() & 1;
        InitChunk c{.ack = ack,
                    .initiateTag = r.u32(),
                    .aRwnd = r.u32(),
                    .outStreams = r.u16(),
                    .inStreams = r.u16(),
                    .initialTsn = r.u32()};
        for (int i = r.u8() % 4; i > 0; --i) {
          const uint16_t type = r.u16();
          c.params.push_back({type, r.bytes(r.u8())});
        }
        if (ack && (r.u8() & 1)) c.params.push_back({kParamStateCookie, r.bytes(r.u8())});
        peerTag = c.initiateTag;
        PacketBuilder b(opt.remotePort, opt.localPort, ack ? ourTag : 0);
        b.add(c);
        assoc.handleInbound(b.finish(), now);
        break;
      }
    }
  }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  Harness h;
  Reader r{data, size};
  for (int steps = 0; r.n > 0 && steps < 200; ++steps) {
    h.step(r);
    h.drain();
  }
  return 0;
}
