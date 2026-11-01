#pragma once
// The MLow test corpus (fetch_fixtures.cmake): zstd-compressed CBOR, raw PCM,
// JSON. Tests that need a file skip when the corpus was not fetched
// (`-DBAILEYS_MLOW_FIXTURES=ON`, or `-DBAILEYS_MLOW_FIXTURES_DIR=<local copy>`).
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

struct yyjson_doc;

namespace wa::voip::mlow::test {

// A CBOR value: only what the corpus uses (RFC 8949 major types 0-5 and 7).
// Floats keep the width they had on the wire: f32 fixtures compare bit for bit.
struct Cbor {
  using Array = std::vector<Cbor>;
  using Map = std::vector<std::pair<Cbor, Cbor>>;  // in wire order
  std::variant<std::monostate, bool, int64_t, uint64_t, float, double, std::string, std::vector<uint8_t>, Array, Map>
      value;

  [[nodiscard]] const Array& array() const { return std::get<Array>(value); }
  [[nodiscard]] const Map& map() const { return std::get<Map>(value); }
  [[nodiscard]] const std::vector<uint8_t>& bytes() const { return std::get<std::vector<uint8_t>>(value); }
  [[nodiscard]] const std::string& text() const { return std::get<std::string>(value); }
  [[nodiscard]] int64_t integer() const;
  [[nodiscard]] double number() const;  // any numeric value
  [[nodiscard]] bool has(std::string_view key) const;
  [[nodiscard]] const Cbor& at(std::string_view key) const;  // throws when absent
  [[nodiscard]] size_t size() const;                         // of an array or map
  [[nodiscard]] const Cbor& operator[](size_t i) const { return array().at(i); }
};

// Throws std::runtime_error on malformed input or trailing bytes.
Cbor parseCbor(const std::vector<uint8_t>& bytes);

namespace fixtures {

// nullopt when the corpus is absent: GTEST_SKIP.
std::optional<std::filesystem::path> path(std::string_view name);
std::vector<uint8_t> readFile(const std::filesystem::path& p);
std::vector<uint8_t> zstdDecompress(const std::vector<uint8_t>& compressed);
Cbor loadCbor(std::string_view name);  // name.cbor.zst
std::vector<int16_t> loadRawS16(std::string_view name);
using JsonDoc = std::unique_ptr<yyjson_doc, void (*)(yyjson_doc*)>;
JsonDoc loadJson(std::string_view name);
std::vector<uint8_t> unhex(std::string_view hex);  // throws on a missing file or bad JSON

}  // namespace fixtures

#define MLOW_NEED_FIXTURE(name)                      \
  if (!::wa::voip::mlow::test::fixtures::path(name)) \
  GTEST_SKIP() << "MLow corpus not fetched (" << (name) << "): see fixtures.h"

}  // namespace wa::voip::mlow::test
