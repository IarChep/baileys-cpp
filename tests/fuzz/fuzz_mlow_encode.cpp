// Fuzz target: the MLow encoder over frames built from the input (i16 samples, or raw
// float bits when the first byte is odd: NaN, Inf, denormals, huge values), each packet
// then decoded. Invariants: no crash/UB; the encoder's own packets decode without
// concealment or refusal.
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "voip/mlow/decoder.h"
#include "voip/mlow/encoder.h"

using namespace wa::voip::mlow;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;
  static Encoder enc;
  static Decoder dec;
  enc.reset();
  dec.reset();
  const bool floats = (data[0] & 1) != 0;
  const size_t sampleBytes = floats ? 4 : 2;
  std::vector<uint8_t> pkt(kMaxPacketBytes);
  std::vector<float> out(kMaxPacketSamples), f(kFrameSamples);
  std::vector<int16_t> s(kFrameSamples);
  // Frames repeat the input cyclically so short inputs still make whole frames.
  const size_t frames = 1 + (size - 1) / (kFrameSamples * sampleBytes);
  for (size_t fr = 0, at = 1; fr < std::min<size_t>(frames, 4); ++fr) {
    for (size_t i = 0; i < kFrameSamples; ++i) {
      uint8_t b[4];
      for (size_t k = 0; k < sampleBytes; ++k, ++at) b[k] = data[1 + (at - 1) % (size - 1)];
      if (floats) {
        uint32_t u;
        std::memcpy(&u, b, 4);
        f[i] = std::bit_cast<float>(u);
      } else {
        s[i] = static_cast<int16_t>(b[0] | b[1] << 8);
      }
    }
    const auto n = floats ? enc.encode(std::span<const float>(f), pkt) : enc.encode(std::span<const int16_t>(s), pkt);
    if (!n) {
      if (n.error() != Error::BufferOverflow) std::abort();
      continue;
    }
    dec.decode(std::span(pkt).first(*n), out);
    const FrameReport r = dec.takeFrameReport();
    if (r.concealed != 0 || r.offPoint != 0 || r.decoded != 3) std::abort();
  }
  return 0;
}
