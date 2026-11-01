// m:: against the libm the reference build calls (glibc on Linux), and against
// itself on every other platform. `MLOW_MATH_EXHAUSTIVE=1` walks all 2^32 float
// inputs (~1 min per function in Release, tools/check.sh full); otherwise a stride.
#include <gtest/gtest.h>
#include <math.h>

#include <algorithm>
#include <atomic>
#include <bit>
#include <cfloat>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <limits>
#include <numbers>
#include <string>
#include <thread>
#include <vector>

#include "voip/mlow/math.h"

namespace m = wa::voip::mlow::m;

namespace {

bool exhaustive() { return std::getenv("MLOW_MATH_EXHAUSTIVE") != nullptr; }

bool same(float a, float b) {
  return std::bit_cast<uint32_t>(a) == std::bit_cast<uint32_t>(b) || (std::isnan(a) && std::isnan(b));
}

// Runs check(i) over [0, n), split across the cores; returns how many failed and the first one.
struct Scan {
  uint64_t failures = 0, first = 0;
};
Scan scan(uint64_t n, const std::function<bool(uint64_t)>& check) {
  const uint64_t threads = std::max(1u, std::thread::hardware_concurrency());
  std::atomic<uint64_t> failures{0}, first{std::numeric_limits<uint64_t>::max()};
  std::vector<std::jthread> pool;
  for (uint64_t t = 0; t < threads; ++t)
    pool.emplace_back([&, t] {
      uint64_t bad = 0, lowest = std::numeric_limits<uint64_t>::max();
      for (uint64_t i = n * t / threads; i < n * (t + 1) / threads; ++i)
        if (!check(i)) {
          ++bad;
          lowest = std::min(lowest, i);
        }
      failures += bad;
      for (uint64_t cur = first.load(); lowest < cur && !first.compare_exchange_weak(cur, lowest);) {}
    });
  pool.clear();
  return {failures, first};
}

struct Unary {
  const char* name;
  float (*ours)(float) noexcept;
  float (*theirs)(float);
};

const Unary kUnary[] = {
    {"expf", m::expf, ::expf},    {"exp2f", m::exp2f, ::exp2f},    {"logf", m::logf, ::logf},
    {"log2f", m::log2f, ::log2f}, {"log10f", m::log10f, ::log10f}, {"sinf", m::sinf, ::sinf},
    {"cosf", m::cosf, ::cosf},    {"tanhf", m::tanhf, ::tanhf},
};

// glibc's FMA build (picked at run time) disagrees with its own non-FMA build on
// these inputs, all out of reach of the codec: |x| >= 17 for sinf, cosf, sincosf,
// and expf(32.6), expf(-63.1). We are its non-FMA build on all 2^32 inputs:
// GLIBC_TUNABLES=glibc.cpu.hwcaps=-FMA,-AVX2,-FMA4 MLOW_MATH_EXHAUSTIVE=1.
constexpr uint32_t kGlibcFmaDisagrees[] = {
    0x418a3adb, 0x418a3adc, 0x418a3add, 0x418a3ade, 0x41bc76d9, 0x4202422f, 0x4202eb4b, 0x4255b0a9, 0x42687a55,
    0x4280ce28, 0x42870e40, 0x42a35c07, 0x42a35d44, 0x42a97360, 0x42c55faa, 0x42cf5854, 0x42d8d23e, 0x42e87a55,
    0xc18a3adb, 0xc18a3adc, 0xc18a3add, 0xc18a3ade, 0xc1bc76d9, 0xc202eb4b, 0xc255b0a9, 0xc2687a55, 0xc27c65d9,
    0xc280ce28, 0xc2870e40, 0xc2a35c07, 0xc2a35d44, 0xc2a97360, 0xc2c55faa, 0xc2cf5854, 0xc2d8d23e, 0xc2e87a55,
};
bool glibcDisagrees(float x) { return std::ranges::binary_search(kGlibcFmaDisagrees, std::bit_cast<uint32_t>(x)); }

// A fixed spread of inputs for the platform-independent digest.
uint32_t goldenInput(uint32_t i) { return i * 0x9e3779b1u; }

uint64_t fnv(uint64_t h, uint32_t v) {
  for (int s = 0; s < 32; s += 8) h = (h ^ (v >> s & 0xff)) * 0x100000001b3ull;
  return h;
}
uint32_t bitsOf(float f) { return std::isnan(f) ? 0x7fc00000u : std::bit_cast<uint32_t>(f); }

template <class F>
uint64_t digest(F f) {
  uint64_t h = 0xcbf29ce484222325ull;
  for (uint32_t i = 0; i < 4096; ++i) h = fnv(h, bitsOf(f(std::bit_cast<float>(goldenInput(i)))));
  return h;
}

int64_t ulps(double a, double b) {
  const auto ia = std::bit_cast<int64_t>(a), ib = std::bit_cast<int64_t>(b);
  return ia > ib ? ia - ib : ib - ia;
}

}  // namespace

TEST(Mlow, BuildFlagsAreStrict) {
#ifdef __FAST_MATH__
  FAIL() << "-ffast-math";
#endif
  EXPECT_EQ(FLT_EVAL_METHOD, 0);
  EXPECT_TRUE(m::fpIsStrict());
}

#if defined(__GLIBC__) && __GLIBC_PREREQ(2, 43)

TEST(MlowMath, Float32ExhaustiveMatchesGlibc) {
  const uint64_t stride = exhaustive() ? 1 : 251;
  for (const Unary& f : kUnary) {
    const Scan r = scan((1ull << 32) / stride, [&](uint64_t i) {
      const float x = std::bit_cast<float>(static_cast<uint32_t>(i * stride));
      return same(f.ours(x), f.theirs(x)) || glibcDisagrees(x);
    });
    const float x = std::bit_cast<float>(static_cast<uint32_t>(r.first * stride));
    EXPECT_EQ(r.failures, 0u) << f.name << " first at x=" << std::hexfloat << x << " ours=" << f.ours(x)
                              << " glibc=" << f.theirs(x);
  }
}

TEST(MlowMath, SincosfExhaustiveMatchesGlibc) {
  const uint64_t stride = exhaustive() ? 1 : 251;
  const Scan r = scan((1ull << 32) / stride, [&](uint64_t i) {
    const float x = std::bit_cast<float>(static_cast<uint32_t>(i * stride));
    float s = 0, c = 0, gs = 0, gc = 0;
    m::sincosf(x, s, c);
    ::sincosf(x, &gs, &gc);
    return (same(s, gs) && same(c, gc)) || glibcDisagrees(x);
  });
  EXPECT_EQ(r.failures, 0u) << std::hexfloat << std::bit_cast<float>(static_cast<uint32_t>(r.first * stride));
}

// Raw bit patterns (edge cases and huge exponents), then what the codec feeds it:
// bases 10 and e, positive bases to the powers 3, 4 and a transition speed.
TEST(MlowMath, PowfSampledMatchesGlibc) {
  const uint64_t n = exhaustive() ? 1'000'000'000 : 1 << 22;
  const Scan r = scan(n, [&](uint64_t i) {
    uint64_t z = (i + 1) * 0x9e3779b97f4a7c15ull;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z ^= z >> 27;
    float x = std::bit_cast<float>(static_cast<uint32_t>(z));
    float y = std::bit_cast<float>(static_cast<uint32_t>(z >> 32));
    const float u = static_cast<float>(static_cast<uint32_t>(z) >> 8) * 0x1p-24f;
    const float v = static_cast<float>(static_cast<uint32_t>(z >> 32) >> 8) * 0x1p-24f;
    switch (i % 4) {
      case 1: x = 10.0f, y = (v - 0.5f) * 40.0f; break;
      case 2: x = u * 2.0f, y = (v - 0.5f) * 16.0f; break;
      case 3: x = u * 100.0f, y = static_cast<float>(i % 8); break;
      default: break;
    }
    return same(m::powf(x, y), ::powf(x, y));
  });
  EXPECT_EQ(r.failures, 0u) << "first sample " << r.first;
}

TEST(MlowMath, PowfSpecialValuesMatchGlibc) {
  const float inf = std::numeric_limits<float>::infinity(), nan = std::numeric_limits<float>::quiet_NaN();
  const float vals[] = {0.0f,   -0.0f,  1.0f,    -1.0f,   2.0f,      -2.0f,         0.5f,          -0.5f,   3.0f,
                        -3.0f,  inf,    -inf,    nan,     0x1p-149f, -0x1p-149f,    0x1p-126f,     FLT_MAX, -FLT_MAX,
                        127.0f, 128.0f, -149.0f, -150.0f, 0x1p24f,   0x1.000002p0f, 0x1.fffffep-1f};
  for (const float x : vals)
    for (const float y : vals) EXPECT_TRUE(same(m::powf(x, y), ::powf(x, y))) << x << " ^ " << y;
}

// glibc's double cos has no single answer: its FMA and non-FMA builds differ.
// Ours is correctly rounded but for ~2^-20 of inputs: at most 1 ulp from either
// build, equal on all but ~0.15% of f32 inputs.
TEST(MlowMath, DoubleCosCloseToGlibc) {
  constexpr uint64_t kN = 1ull << 24;
  const auto check = [](auto input) {
    const Scan far = scan(kN, [&](uint64_t i) { return ulps(m::cos(input(i)), ::cos(input(i))) <= 1; });
    EXPECT_EQ(far.failures, 0u) << "first sample " << far.first;
    const Scan off = scan(kN, [&](uint64_t i) { return m::cos(input(i)) == ::cos(input(i)); });
    std::printf("[ cos f64 ] differs from glibc on %" PRIu64 " of %" PRIu64 "\n", off.failures, kN);
    EXPECT_LT(off.failures, kN >> 8);
#ifdef __x86_64__
    // cosl has 11 more bits: an independent accuracy check.
    const Scan wrong = scan(kN, [&](uint64_t i) {
      return m::cos(input(i)) == static_cast<double>(::cosl(static_cast<long double>(input(i))));
    });
    EXPECT_LT(wrong.failures, kN >> 10);
#endif
  };
  check([](uint64_t i) {  // nlsf2a: an f32 in [0, pi]
    return static_cast<double>(static_cast<float>(i) * (std::numbers::pi_v<float> * 0x1p-24f));
  });
  check([](uint64_t i) {  // gen_cos_row: a double in [0, 2 pi)
    return static_cast<double>((i + 1) * 0x9e3779b97f4a7c15ull >> 11) * 0x1p-53 * 2 * std::numbers::pi;
  });
}

#endif  // glibc

TEST(MlowMath, DoubleCosSpecials) {
  EXPECT_EQ(m::cos(0.0), 1.0);
  EXPECT_EQ(m::cos(-0.0), 1.0);
  EXPECT_EQ(m::cos(-1.5), m::cos(1.5));
  EXPECT_EQ(m::cos(std::numbers::pi), -1.0);
  EXPECT_TRUE(std::isnan(m::cos(std::numeric_limits<double>::quiet_NaN())));
  EXPECT_TRUE(std::isnan(m::cos(std::numeric_limits<double>::infinity())));
}

// Digests of the glibc-verified results: the same on every platform build.
TEST(MlowMath, SameOnAllPlatforms) {
  EXPECT_EQ(digest(m::expf), 1715337484645769938ull);
  EXPECT_EQ(digest(m::exp2f), 8342979527535237614ull);
  EXPECT_EQ(digest(m::logf), 3143913264348476224ull);
  EXPECT_EQ(digest(m::log2f), 1500401540742483590ull);
  EXPECT_EQ(digest(m::log10f), 318947141067498559ull);
  EXPECT_EQ(digest(m::sinf), 6608222525883963385ull);
  EXPECT_EQ(digest(m::cosf), 14883589308372472457ull);
  EXPECT_EQ(digest(m::tanhf), 6605646136244563841ull);
  EXPECT_EQ(digest([](float x) { return m::powf(0x1.8p1f, x); }), 1854836459512901549ull);
  EXPECT_EQ(digest([](float x) { return m::powf(x, 0.75f); }), 15913255470740738956ull);
  EXPECT_EQ(digest([](float x) {
              float s = 0, c = 0;
              m::sincosf(x, s, c);
              return s + c;
            }),
            2460167007861143831ull);
  EXPECT_EQ(digest([](float x) { return static_cast<float>(m::cos(static_cast<double>(x))); }), 4152673653715686475ull);
}
