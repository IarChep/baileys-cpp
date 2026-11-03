// The MLow test corpus and the Rust reference harness themselves.
#include <gtest/gtest.h>
#include <mbedtls/sha256.h>

#include <array>
#include <fstream>
#include <sstream>
#include <string>

#include "fixtures.h"
#include "rust_ref.h"

using namespace wa::voip::mlow::test;

namespace {

std::string sha256Hex(const std::vector<uint8_t>& b) {
  std::array<uint8_t, 32> d{};
  mbedtls_sha256(b.data(), b.size(), d.data(), 0);
  std::string out;
  for (const uint8_t x : d) {
    static constexpr char kHex[] = "0123456789abcdef";
    out.push_back(kHex[x >> 4]);
    out.push_back(kHex[x & 15]);
  }
  return out;
}

}  // namespace

// Every file against the hash pinned in fetch_fixtures.cmake.
TEST(MlowFixtures, ShaMatchesProvenance) {
  MLOW_NEED_FIXTURE("SHA256SUMS");
  std::ifstream sums(*fixtures::path("SHA256SUMS"));
  std::string name, want;
  int n = 0;
  while (sums >> name >> want) {
    const auto p = fixtures::path(name);
    ASSERT_TRUE(p) << name;
    EXPECT_EQ(sha256Hex(fixtures::readFile(*p)), want) << name;
    ++n;
  }
  EXPECT_EQ(n, 45);
}

TEST(MlowFixtures, CborReaderReadsWasmParams) {
  MLOW_NEED_FIXTURE("wasm_params.cbor.zst");
  const Cbor c = fixtures::loadCbor("wasm_params.cbor.zst");
  const Cbor& records = std::holds_alternative<Cbor::Array>(c.value) ? c : c.at("records");
  EXPECT_EQ(records.size(), 330u);
}

TEST(Cbor, Scalars) {
  EXPECT_EQ(parseCbor({0x18, 0x64}).integer(), 100);
  EXPECT_EQ(parseCbor({0x38, 0x63}).integer(), -100);
  EXPECT_EQ(parseCbor({0x63, 'a', 'b', 'c'}).text(), "abc");
  EXPECT_EQ(parseCbor({0x42, 1, 2}).bytes(), (std::vector<uint8_t>{1, 2}));
  EXPECT_EQ(std::get<float>(parseCbor({0xf9, 0x3c, 0x00}).value), 1.0f);        // half
  EXPECT_EQ(std::get<float>(parseCbor({0xf9, 0x00, 0x01}).value), 0x1p-24f);    // half subnormal
  EXPECT_EQ(std::get<float>(parseCbor({0xfa, 0x3f, 0xc0, 0, 0}).value), 1.5f);  // single
  EXPECT_EQ(std::get<double>(parseCbor({0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0}).value), 1.5);
  EXPECT_TRUE(std::get<bool>(parseCbor({0xf5}).value));
  const Cbor m = parseCbor({0xa1, 0x61, 'k', 0x82, 1, 2});
  EXPECT_EQ(m.at("k")[1].integer(), 2);
  EXPECT_THROW(parseCbor({0x01, 0x02}), std::runtime_error);  // trailing byte
  EXPECT_THROW(parseCbor({0x63, 'a'}), std::runtime_error);   // truncated
}

// The harness encodes synth_mic.raw and decodes it again.
TEST(MlowRef, RoundTripsSynthMic) {
  MLOW_NEED_FIXTURE("synth_mic.raw");
  auto ref = RustRef::start();
  if (!ref) GTEST_SKIP() << "built without BAILEYS_MLOW_RUST_REFERENCE";
  EXPECT_EQ(ref->version(), "0d1373a8");
  const auto pcm = fixtures::loadRawS16("synth_mic.raw");
  const auto packets = ref->encode(std::span<const int16_t>(pcm));
  ASSERT_EQ(packets.size(), 110u);
  std::vector<std::vector<uint8_t>> payloads;
  for (const auto& p : packets) {
    ASSERT_TRUE(p);
    payloads.push_back(*p);
  }
  for (const auto& d : ref->decode(0, payloads)) EXPECT_EQ(d.pcm.size(), 960u);
}
