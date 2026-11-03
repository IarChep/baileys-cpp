// Fuzz target: RTP header parsing and the WARP-protected media pipeline
// (src/voip/rtp, keys). The input scripts packets: valid ones protected by a
// sender pipeline (some then bit-flipped) and raw bytes.
// Invariants beyond no crash/UB: a packet that fails unprotect leaves the
// receiver exactly as it was (ROC, replay window), checked against a twin
// receiver that never saw it; a header that parses reports a length within
// the packet.
#include <FuzzedDataProvider.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <vector>

#include "voip/rtp.h"

using namespace wa;
using namespace wa::voip;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider in(data, size);
  const Bytes key(32, 0x42);
  MediaPipeline sender(key, "111:1@lid", "222:2@lid", 0x01020304, 960);
  MediaPipeline rx(key, "222:2@lid", "111:1@lid", 0x05060708, 960),
      twin(key, "222:2@lid", "111:1@lid", 0x05060708, 960);
  while (in.remaining_bytes() > 0) {
    Bytes packet;
    if (in.ConsumeBool()) {
      RtpHeader h;
      h.seq = in.ConsumeIntegral<uint16_t>();
      h.timestamp = in.ConsumeIntegral<uint32_t>();
      h.ssrc = 0x01020304;
      h.marker = in.ConsumeBool();
      if (in.ConsumeBool()) h.extProfile = kWhatsappExtProfile;
      const auto payload = in.ConsumeBytes<uint8_t>(in.ConsumeIntegralInRange<size_t>(0, 64));
      packet = sender.protectRtp(h, payload);
      if (in.ConsumeBool() && !packet.empty())
        packet[in.ConsumeIntegralInRange<size_t>(0, packet.size() - 1)] ^= in.ConsumeIntegralInRange<uint8_t>(1, 255);
    } else {
      packet = in.ConsumeBytes<uint8_t>(in.ConsumeIntegralInRange<size_t>(0, 96));
    }
    if (auto len = rtpHeaderLength(packet); len && *len > packet.size()) std::abort();
    (void)parseRtpHeader(packet);
    const auto got = rx.unprotect(packet);
    if (got) {
      if (!twin.unprotect(packet)) std::abort();  // the twin saw every accepted packet too
    }
    // both must agree on a fresh valid packet afterwards: a failed one moved no state
    RtpHeader probe;
    probe.seq = in.ConsumeIntegral<uint16_t>();
    probe.ssrc = 0x01020304;
    const Bytes check = sender.protectRtp(probe, Bytes{1, 2, 3});
    if (rx.unprotect(check).has_value() != twin.unprotect(check).has_value()) std::abort();
  }
  return 0;
}
