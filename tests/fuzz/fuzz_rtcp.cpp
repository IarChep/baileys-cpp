// Fuzz target: compound RTCP parsing and SRTCP (src/voip/rtcp): sender-report
// timing, keyframe requests, unprotect with fixed keys (raw bytes, and packets
// protected here with some bytes flipped).
// Invariants beyond no crash/UB: an unprotected packet round-trips to what was
// protected; a flipped one never authenticates as the original.
#include <FuzzedDataProvider.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "voip/keys.h"
#include "voip/rtcp.h"

using namespace wa;
using namespace wa::voip;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider in(data, size);
  static const SrtpKeys keys = deriveE2eSrtcpKeys(Bytes(32, 7), "111:1@lid");
  const uint32_t ssrc = in.ConsumeIntegral<uint32_t>(), index = in.ConsumeIntegralInRange<uint32_t>(0, 0x7fffffff);
  const auto body = in.ConsumeBytes<uint8_t>(in.ConsumeIntegralInRange<size_t>(0, 256));
  (void)parseSenderReportTiming(body);
  (void)requestsKeyframe(body, ssrc);
  (void)unprotectSrtcp(keys, ssrc, body);
  if (body.size() >= 8) {
    Bytes packet = protectSrtcp(keys, ssrc, index, body);
    const bool flip = in.ConsumeBool();
    if (flip)
      packet[in.ConsumeIntegralInRange<size_t>(0, packet.size() - 1)] ^= in.ConsumeIntegralInRange<uint8_t>(1, 255);
    const auto got = unprotectSrtcp(keys, ssrc, packet);
    if (!flip && (!got || got->first != Bytes(body.begin(), body.end()) || got->second != index)) std::abort();
    if (flip && got && got->first == Bytes(body.begin(), body.end()) && got->second == index) std::abort();
  }
  return 0;
}
