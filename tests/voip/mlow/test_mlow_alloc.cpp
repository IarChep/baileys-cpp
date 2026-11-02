// Steady state allocates nothing: after warm-up, encoding and decoding never
// reach the heap. Its own binary, for the global operator new, and not built
// under sanitizers, which replace it.
#include <gtest/gtest.h>

#include <cmath>
#include <cstdlib>
#include <memory>
#include <new>
#include <vector>

#include "voip/mlow/decoder.h"
#include "voip/mlow/encoder.h"

static long allocations = 0;

void* operator new(size_t n) {
  ++allocations;
  if (void* p = std::malloc(n ? n : 1)) return p;
  throw std::bad_alloc();
}
void* operator new[](size_t n) { return operator new(n); }
void* operator new(size_t n, std::align_val_t a) {
  ++allocations;
  void* p = nullptr;
  if (posix_memalign(&p, static_cast<size_t>(a), n ? n : 1) != 0) throw std::bad_alloc();
  return p;
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, size_t) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete[](void* p, size_t) noexcept { std::free(p); }
void operator delete(void* p, std::align_val_t) noexcept { std::free(p); }
void operator delete(void* p, size_t, std::align_val_t) noexcept { std::free(p); }

using namespace wa::voip::mlow;

TEST(Mlow, SteadyStateAllocatesNothing) {
  auto enc = std::make_unique<Encoder>();
  auto dec = std::make_unique<Decoder>();
  std::vector<float> pcm(kFrameSamples), out(kMaxPacketSamples);
  std::vector<uint8_t> pkt(kMaxPacketBytes);
  const auto frame = [&](int f) {
    // Speech-like, silence and noise in turn: every encoder and decoder path.
    for (size_t i = 0; i < pcm.size(); ++i) {
      const double t = static_cast<double>(static_cast<size_t>(f) * kFrameSamples + i) / 16000.0;
      pcm[i] =
          f % 7 == 3 ? 0.0f : static_cast<float>(0.3 * std::sin(2 * 3.14159 * 150 * t) + 0.05 * std::sin(t * 9000.0));
    }
    const auto n = enc->encode(std::span<const float>(pcm), pkt);
    ASSERT_TRUE(n);
    dec->decode(std::span(pkt).first(*n), out);
    dec->decode({}, out);  // a lost packet too
  };
  for (int f = 0; f < 20; ++f) frame(f);
  allocations = 0;
  for (int f = 20; f < 1020; ++f) frame(f);
  EXPECT_EQ(allocations, 0);
}
