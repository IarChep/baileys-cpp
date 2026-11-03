// Fuzz target: the MLow decoder over a stream of payloads taken from the input
// ([redundancy byte] then [len byte, payload]...), one decoder throughout so state
// carried from a malformed packet is exercised. Invariants: no crash/UB; never
// more than kMaxPacketSamples; a lost or malformed packet is silence.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

#include "voip/mlow/decoder.h"

using namespace wa::voip::mlow;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  static Decoder dec;  // reset per input below; static to keep its 20 KB off the stack
  dec.reset();
  dec.setRedundancy(data[0] & 1);
  std::vector<float> out(kMaxPacketSamples);
  for (size_t at = 1; at < size;) {
    const size_t len = std::min<size_t>(data[at], size - at - 1);
    const std::span<const uint8_t> payload(data + at + 1, len);
    at += 1 + len;
    const size_t n = dec.decode(payload, out);
    if (n == 0 || n > kMaxPacketSamples) std::abort();
    const FrameReport r = dec.takeFrameReport();
    if (r.concealed > 0 && r.decoded == 0)
      for (size_t i = 0; i < n; ++i)
        if (out[i] != 0.0f) std::abort();
  }
  return 0;
}
