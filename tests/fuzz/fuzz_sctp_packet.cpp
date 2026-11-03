// SCTP wire parser: any accepted packet's chunks must survive a rebuild
// through PacketBuilder::addRaw and a re-parse unchanged, and every typed
// view must stay inside the input.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <vector>

#include "sctp/wire.h"

using namespace wa::sctp;

namespace {

struct Seen {
  ChunkType type;
  uint8_t flags;
  std::vector<uint8_t> value;
  bool operator==(const Seen&) const = default;
};

std::vector<Seen> chunksOf(const PacketView& p) {
  std::vector<Seen> out;
  for (const ChunkView& c : p.chunks()) {
    out.push_back({c.type, c.flags, {c.value.begin(), c.value.end()}});
    size_t sink = 0;
    if (const auto d = DataChunkView::parse(c)) sink += d->payload.size() + d->tsn;
    if (const auto d = IDataChunkView::parse(c)) sink += d->payload.size() + d->mid;
    if (const auto i = InitChunkView::parse(c))
      for (const ParamView& prm : i->params) sink += prm.value.size() + prm.type;
    if (const auto s = SackChunkView::parse(c)) {
      for (const GapBlock g : s->gaps) sink += g.end - g.start;
      for (const uint32_t t : s->duplicates) sink += t;
    }
    (void)sink;
  }
  return out;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::span<const uint8_t> in(data, size);
  (void)PacketView::parse(in, true);
  const auto p = PacketView::parse(in, false);
  if (!p) return 0;
  const auto chunks = chunksOf(*p);
  PacketBuilder b(p->header().srcPort, p->header().dstPort, p->header().vtag);
  for (const Seen& c : chunks)
    if (!b.addRaw(c.type, c.flags, c.value)) std::abort();
  const auto rebuilt = b.finish();
  const auto again = PacketView::parse(rebuilt, true);
  if (!again || chunksOf(*again) != chunks) std::abort();
  return 0;
}
