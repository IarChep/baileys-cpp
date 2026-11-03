// Fuzz targets: the C++ and Rust MLow codecs side by side (the Rust one as the
// harness subprocess, started once). MLOW_DIFF_DECODE: the input as a payload stream
// (fuzz_mlow_decode's layout); otherwise frames to encode (fuzz_mlow_encode's
// layout, i16 only). Invariant: identical packets, PCM and frame reports.
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <vector>

#include "rust_ref.h"
#include "voip/mlow/decoder.h"
#include "voip/mlow/encoder.h"

using namespace wa::voip::mlow;
using namespace wa::voip::mlow::test;

namespace {

RustRef& ref() {
  static std::optional<RustRef> r = RustRef::start();
  if (!r) std::abort();
  return *r;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;
  ref().reset();
#ifdef MLOW_DIFF_DECODE
  const int red = data[0] & 1;
  std::vector<std::vector<uint8_t>> payloads;
  for (size_t at = 1; at < size;) {
    const size_t len = std::min<size_t>(data[at], size - at - 1);
    payloads.emplace_back(data + at + 1, data + at + 1 + len);
    at += 1 + len;
  }
  const auto theirs = ref().decode(red, payloads);
  static Decoder dec;
  dec.reset();
  dec.setRedundancy(red);
  std::vector<float> out(kMaxPacketSamples);
  for (size_t i = 0; i < payloads.size(); ++i) {
    const size_t n = dec.decode(payloads[i], out);
    const FrameReport r = dec.takeFrameReport();
    if (theirs[i].panicked) {  // a Rust bug, not ours: both start over
      dec.reset();
      continue;
    }
    if (n != theirs[i].pcm.size()) std::abort();
    for (size_t k = 0; k < n; ++k)
      if (std::bit_cast<uint32_t>(out[k]) != std::bit_cast<uint32_t>(theirs[i].pcm[k])) std::abort();
    if ((std::array<uint8_t, 4>{r.decoded, r.concealed, r.offPoint, r.inactiveOrSid}) != theirs[i].report) std::abort();
  }
#else
  std::vector<int16_t> pcm(kFrameSamples * 2);
  for (size_t i = 0; i < pcm.size(); ++i)
    pcm[i] = static_cast<int16_t>(data[(2 * i) % size] | data[(2 * i + 1) % size] << 8);
  const auto theirs = ref().encode(std::span<const int16_t>(pcm));
  static Encoder enc;
  enc.reset();
  std::vector<uint8_t> pkt(kMaxPacketBytes);
  for (size_t f = 0; f < 2; ++f) {
    const auto n = enc.encode(std::span<const int16_t>(pcm).subspan(f * kFrameSamples, kFrameSamples), pkt);
    if (n.has_value() != theirs[f].has_value()) std::abort();
    if (n && std::vector<uint8_t>(pkt.begin(), pkt.begin() + static_cast<std::ptrdiff_t>(*n)) != *theirs[f])
      std::abort();
  }
#endif
  return 0;
}
