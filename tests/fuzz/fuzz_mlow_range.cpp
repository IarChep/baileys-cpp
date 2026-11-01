// Fuzz target: the MLow range decoder on arbitrary bytes, driven by a script
// taken from the input, plus the packet layers (SplitRed, multiframe, TOC).
// Invariants: no crash/UB; tell() never runs past what the reads could
// consume; the encoder's own output decodes back to the same symbols.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <vector>

#include "voip/mlow/packet.h"
#include "voip/mlow/range_coder.h"

using namespace wa::voip::mlow;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::span<const uint8_t> in(data, size);
  (void)redMainFrame(in);
  RedFrame frames[8];
  (void)depackSplitRed(in, frames);
  if (const auto m = splitMultiframe(in))
    for (size_t i = 0; i < m->count; ++i) (void)parseToc(m->frames[i][0]);

  // First half: the script; second half: the coded bytes.
  const size_t half = size / 2;
  const auto script = in.first(half);
  RangeDecoder d(in.subspan(half));
  constexpr uint8_t kIcdf[] = {255, 200, 150, 90, 30, 0};
  constexpr uint16_t kCdf[] = {3, 9, 9, 40, 32767};
  for (size_t i = 0; i + 1 < script.size(); i += 2) {
    const uint32_t a = script[i + 1];
    switch (script[i] % 9) {
      case 0: (void)d.decodeIcdf(kIcdf, 8); break;
      case 1: (void)d.bits(a % 25); break;
      case 2: (void)d.bitLogp(1 + a % 15); break;
      case 3: (void)d.decodeUint(2 + a * 37); break;
      case 4: (void)d.decodeCdf(kCdf); break;
      case 5: (void)d.decodeCdfWindow(kCdf, a % 8, 2 + a % 5); break;
      case 6: (void)d.decodeRawSymbol(1 + a % 8); break;
      case 7: (void)d.decode64FineSym(); break;
      default: (void)d.decodeCdfLe16(in.subspan(half, std::min<size_t>(in.size() - half, 2 * (a % 6)))); break;
    }
  }
  // Every symbol read costs at least a fraction of a bit; tell() is bounded by bits read.
  if (d.err() == 0 && d.tell() > static_cast<int>(8 * (size - half) + 32 * script.size() + 64)) std::abort();

  // Round trip: the script's symbols through the encoder and back.
  std::vector<uint8_t> buf(64 + 4 * script.size());
  RangeEncoder e(buf);
  std::vector<uint32_t> syms;
  for (size_t i = 0; i + 1 < script.size(); i += 2) {
    const uint32_t ft = 2 + script[i] * 3u, s = script[i + 1] % ft;
    syms.push_back(s);
    e.encodeUint(s, ft);
  }
  e.done();
  if (e.err() != 0) return 0;
  RangeDecoder r(buf);
  for (size_t i = 0, k = 0; i + 1 < script.size(); i += 2, ++k)
    if (r.decodeUint(2 + script[i] * 3u) != syms[k]) std::abort();
  return 0;
}
