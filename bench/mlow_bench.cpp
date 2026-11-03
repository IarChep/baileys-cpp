// MLow encode and decode, µs per 60 ms frame: ours, and whatsapp-rust's through the
// harness (same frames, same fresh-codec-per-rep loop) when it is built.
//   mlow_bench [reps]   (input: the corpus' synth_mic.raw, 110 frames)
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <vector>

#include "fixtures.h"
#include "rust_ref.h"
#include "voip/mlow/decoder.h"
#include "voip/mlow/encoder.h"

using namespace wa::voip::mlow;
using namespace wa::voip::mlow::test;

int main(int argc, char** argv) {
  const int reps = argc > 1 ? std::atoi(argv[1]) : 20;
  if (!fixtures::path("synth_mic.raw")) {
    std::fprintf(stderr, "needs the MLow corpus (BAILEYS_MLOW_FIXTURES_DIR)\n");
    return 1;
  }
  const auto pcm = fixtures::loadRawS16("synth_mic.raw");
  const size_t n = pcm.size() / kFrameSamples;
  std::vector<std::vector<uint8_t>> packets(n, std::vector<uint8_t>(kMaxPacketBytes));
  std::vector<size_t> sizes(n);
  std::vector<float> out(kMaxPacketSamples);
  using Clock = std::chrono::steady_clock;
  Clock::duration encT{}, decT{};
  for (int r = 0; r < reps; ++r) {
    auto enc = std::make_unique<Encoder>();
    auto t = Clock::now();
    for (size_t f = 0; f < n; ++f)
      sizes[f] = *enc->encode(std::span(pcm).subspan(f * kFrameSamples, kFrameSamples), packets[f]);
    encT += Clock::now() - t;
    auto dec = std::make_unique<Decoder>();
    t = Clock::now();
    for (size_t f = 0; f < n; ++f) dec->decode(std::span(packets[f]).first(sizes[f]), out);
    decT += Clock::now() - t;
  }
  const auto perFrame = [&](Clock::duration d) {
    return std::chrono::duration<double, std::micro>(d).count() / static_cast<double>(reps * static_cast<int>(n));
  };
  std::printf("%-6s encode %8.1f us/frame   decode %7.1f us/frame\n", "C++", perFrame(encT), perFrame(decT));
  if (auto ref = RustRef::start()) {
    const auto [e, d] = ref->bench(reps, pcm);
    std::printf("%-6s encode %8.1f us/frame   decode %7.1f us/frame\n", "Rust", static_cast<double>(e) / 1000.0,
                static_cast<double>(d) / 1000.0);
  }
}
