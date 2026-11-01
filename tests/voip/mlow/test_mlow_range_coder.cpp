// The range coder against the captured WASM vectors (rc_vectors) and itself.
#include <gtest/gtest.h>

#include <array>
#include <vector>

#include "fixtures.h"
#include "voip/mlow/range_coder.h"

using namespace wa::voip::mlow;
using namespace wa::voip::mlow::test;

namespace {

constexpr std::array<uint8_t, 6> kIcdf = {255, 200, 150, 90, 30, 0};

std::vector<uint8_t> unhex(const std::string& s) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < s.size(); i += 2)
    out.push_back(static_cast<uint8_t>(std::stoi(s.substr(i, 2), nullptr, 16)));
  return out;
}

uint32_t u(const Cbor& op, const char* k) { return static_cast<uint32_t>(op.at(k).integer()); }

std::vector<std::vector<uint16_t>> cdfTables(const Cbor& v) {
  std::vector<std::vector<uint16_t>> out;
  for (const Cbor& t : v.at("cdfTables").array()) {
    out.emplace_back();
    for (const Cbor& x : t.array()) out.back().push_back(static_cast<uint16_t>(x.integer()));
  }
  return out;
}

}  // namespace

TEST(MlowRangeCoder, DecoderMatchesVectors) {
  MLOW_NEED_FIXTURE("rc_vectors.cbor.zst");
  const Cbor v = fixtures::loadCbor("rc_vectors.cbor.zst");
  const auto bytes = unhex(v.at("bytesHex").text());
  RangeDecoder d(bytes);
  size_t i = 0;
  for (const Cbor& op : v.at("ops").array()) {
    const uint32_t a = u(op, "a"), b = u(op, "b");
    switch (u(op, "kind")) {
      case 0: EXPECT_EQ(d.decodeIcdf(kIcdf, 8), static_cast<int>(a)) << i; break;
      case 1: EXPECT_EQ(d.bits(a), b) << i; break;
      case 2: EXPECT_EQ(static_cast<uint32_t>(d.bitLogp(a)), b) << i; break;
      default: EXPECT_EQ(d.decodeUint(a), b) << i; break;
    }
    ++i;
  }
  EXPECT_GT(i, 0u);
  EXPECT_EQ(d.err(), 0);

  const auto tables = cdfTables(v);
  const auto cdfBytes = unhex(v.at("cdfBytesHex").text());
  RangeDecoder c(cdfBytes);
  for (const Cbor& op : v.at("cdfOps").array())
    EXPECT_EQ(c.decodeCdf(tables.at(u(op, "kind"))), static_cast<int>(u(op, "a")));
  EXPECT_EQ(c.err(), 0);
}

TEST(MlowRangeCoder, EncoderMatchesVectors) {
  MLOW_NEED_FIXTURE("rc_vectors.cbor.zst");
  const Cbor v = fixtures::loadCbor("rc_vectors.cbor.zst");
  const auto want = unhex(v.at("bytesHex").text());
  std::vector<uint8_t> out(want.size());
  RangeEncoder e(out);
  for (const Cbor& op : v.at("ops").array()) {
    const uint32_t a = u(op, "a"), b = u(op, "b");
    switch (u(op, "kind")) {
      case 0: e.encodeIcdf(static_cast<int>(a), kIcdf, 8); break;
      case 1: e.bits(b, a); break;
      case 2: e.bitLogp(static_cast<int>(b), a); break;
      default: e.encodeUint(b, a); break;
    }
  }
  e.done();
  EXPECT_EQ(e.err(), 0);
  EXPECT_EQ(out, want);

  const auto tables = cdfTables(v);
  const auto cdfWant = unhex(v.at("cdfBytesHex").text());
  std::vector<uint8_t> cdfOut(cdfWant.size());
  RangeEncoder c(cdfOut);
  for (const Cbor& op : v.at("cdfOps").array()) c.encodeCdf(static_cast<int>(u(op, "a")), tables.at(u(op, "kind")));
  c.done();
  EXPECT_EQ(c.err(), 0);
  EXPECT_EQ(cdfOut, cdfWant);
}

// Every primitive, both directions, over LCG scripts (rangecoder.rs round trip).
TEST(MlowRangeCoder, RoundTripsRandomScripts) {
  constexpr std::array<uint16_t, 5> cdf0 = {0, 3, 7, 12, 20};
  constexpr std::array<uint16_t, 4> cdf1 = {5, 8, 14, 30};
  struct Op {
    int kind;
    uint32_t a, b;
  };
  for (uint32_t seed : {0x13579bdfu, 0x2468ace0u, 0xdeadbeefu, 0x0badf00du}) {
    uint32_t s = seed;
    auto next = [&] { return s = s * 1664525u + 1013904223u; };
    std::vector<Op> ops;
    for (int i = 0; i < 256; ++i) {
      const uint32_t r = next();
      const int kind = static_cast<int>(r % 7);
      if (kind == 0) ops.push_back({0, (r >> 8) % 5, 0});
      else if (kind == 1) ops.push_back({1, (r >> 8) % 4, 0});
      else if (kind == 2) ops.push_back({2, (r >> 8) % 3, 0});
      else if (kind == 3) {
        const uint32_t n = 1 + (r >> 8) % 16;
        ops.push_back({3, next() & ((1u << n) - 1), n});
      } else if (kind == 4) {
        const uint32_t n = 1 + (r >> 8) % 6;
        ops.push_back({4, next() & ((1u << n) - 1), n});
      } else if (kind == 5) ops.push_back({5, (r >> 8) % 64, 0});
      else {
        const uint32_t ft = (r & 1) == 0 ? 200 : 2000;
        ops.push_back({6, next() % ft, ft});
      }
    }
    std::vector<uint8_t> buf(4096);
    RangeEncoder e(buf);
    for (const Op& op : ops) {
      const int a = static_cast<int>(op.a);
      switch (op.kind) {
        case 0: e.encodeIcdf(a, kIcdf, 8); break;
        case 1: e.encodeCdf(a, cdf0); break;
        case 2: e.encodeCdf(a, cdf1); break;
        case 3: e.bits(op.a, op.b); break;
        case 4: e.encodeRawSymbol(op.a, op.b); break;
        case 5: e.encode64FineSym(a); break;
        default: e.encodeUint(op.a, op.b); break;
      }
    }
    e.done();
    ASSERT_EQ(e.err(), 0);
    RangeDecoder d(buf);
    for (size_t i = 0; i < ops.size(); ++i) {
      const Op& op = ops[i];
      const int a = static_cast<int>(op.a);
      switch (op.kind) {
        case 0: EXPECT_EQ(d.decodeIcdf(kIcdf, 8), a) << i; break;
        case 1: EXPECT_EQ(d.decodeCdf(cdf0), a) << i; break;
        case 2: EXPECT_EQ(d.decodeCdf(cdf1), a) << i; break;
        case 3: EXPECT_EQ(d.bits(op.b), op.a) << i; break;
        case 4: EXPECT_EQ(d.decodeRawSymbol(op.b), op.a) << i; break;
        case 5: EXPECT_EQ(d.decode64FineSym(), a) << i; break;
        default: EXPECT_EQ(d.decodeUint(op.b), op.a) << i; break;
      }
    }
    EXPECT_EQ(d.err(), 0);
  }
}

// Malformed input never reads out of bounds and sets err.
TEST(MlowRangeCoder, DegenerateInputs) {
  RangeDecoder d(std::span<const uint8_t>{});
  EXPECT_EQ(d.decodeCdf(std::array<uint16_t, 1>{0}), 0);
  EXPECT_EQ(d.err(), 1);
  RangeDecoder z(std::span<const uint8_t>{});
  EXPECT_EQ(z.decode(0), 0u);
  EXPECT_EQ(z.err(), 1);
  EXPECT_EQ(z.decodeCdfWindow(std::array<uint16_t, 3>{0, 5, 9}, 2, 4), 0);  // reads 9,0,0,0: degenerate
  std::array<uint8_t, 2> tiny{};
  RangeEncoder e(tiny);
  for (int i = 0; i < 40; ++i) e.encodeUint(1234, 2000);
  e.done();
  EXPECT_EQ(e.err(), -1);
}
