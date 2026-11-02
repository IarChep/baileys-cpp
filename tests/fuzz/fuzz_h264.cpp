// Fuzz target: H.264 packetization and reassembly (src/voip/h264).
// Invariants beyond no crash/UB: an access unit of slices and parameter sets
// built from the input comes back byte-identical through packetizeAu and an
// in-order, lossless H264Depacketizer; arbitrary packets (sequence, timestamp,
// marker, payload all fuzzed) only ever yield access units within the size cap
// that split into non-empty NAL units; the splitter's output re-joins into the
// NAL units it was fed.
#include <FuzzedDataProvider.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

#include "voip/h264.h"

using namespace wa;
using namespace wa::voip;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider in(data, size);

  // 1. a well-formed access unit round-trips
  Bytes au;
  for (int n = in.ConsumeIntegralInRange(1, 6); n > 0; --n) {
    static constexpr uint8_t kTypes[] = {1, 5, 7, 8};
    Bytes nal(in.ConsumeIntegralInRange<size_t>(2, 4000), 0x5a);  // no start code emulation
    nal[0] = static_cast<uint8_t>(0x60 | kTypes[in.ConsumeIntegralInRange<size_t>(0, 3)]);
    nal[1] = in.ConsumeIntegralInRange<uint8_t>(1, 255);
    au.insert(au.end(), {0, 0, 0, 1});
    au.insert(au.end(), nal.begin(), nal.end());
  }
  const auto payloads = packetizeAu(au);
  for (const auto& p : payloads)
    if (p.empty() || p.size() > kH264SingleNalMax) std::abort();
  H264Depacketizer clean;
  std::vector<Bytes> got;
  uint16_t seq = in.ConsumeIntegral<uint16_t>();
  for (size_t i = 0; i < payloads.size(); ++i)
    for (auto& a : clean.push(seq++, 1000, i + 1 == payloads.size(), payloads[i]).accessUnits) got.push_back(a.annexB);
  if (got.size() != 1 || got[0] != au) std::abort();

  // 2. arbitrary packets
  H264Depacketizer d;
  while (in.remaining_bytes() > 0) {
    const bool reuse = !payloads.empty() && in.ConsumeBool();
    const Bytes payload = reuse ? payloads[in.ConsumeIntegralInRange<size_t>(0, payloads.size() - 1)]
                                : in.ConsumeBytes<uint8_t>(in.ConsumeIntegralInRange<size_t>(0, 64));
    const auto r =
        d.push(in.ConsumeIntegral<uint16_t>(), in.ConsumeIntegralInRange<uint32_t>(0, 9000), in.ConsumeBool(), payload);
    for (const auto& a : r.accessUnits) {
      if (a.annexB.empty() || a.annexB.size() > kH264MaxAccessUnit) std::abort();
      for (auto nal : splitAnnexB(a.annexB))
        if (nal.empty()) std::abort();
    }
  }

  // 3. the splitter keeps every NAL unit, in order
  AccessUnitSplitter s;
  Bytes joined;
  for (size_t at = 0; at < au.size();) {
    const size_t n = std::min<size_t>(au.size() - at, 1 + au[at] % 97);
    for (auto& a : s.push(std::span(au).subspan(at, n))) joined.insert(joined.end(), a.begin(), a.end());
    at += n;
  }
  for (auto& a : s.flush()) joined.insert(joined.end(), a.begin(), a.end());
  if (joined != au) std::abort();
  return 0;
}
