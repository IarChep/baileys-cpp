#include "fixtures.h"

#include <yyjson.h>
#include <zstd.h>

#include <bit>
#include <cstring>
#include <fstream>
#include <stdexcept>

namespace wa::voip::mlow::test {
namespace {

class Reader {
 public:
  explicit Reader(const std::vector<uint8_t>& b) : b_(b) {}
  [[nodiscard]] bool atEnd() const { return at_ == b_.size(); }

  uint64_t be(int n) {
    need(static_cast<size_t>(n));
    uint64_t v = 0;
    for (int i = 0; i < n; ++i) v = v << 8 | b_[at_++];
    return v;
  }
  void need(size_t n) const {
    if (b_.size() - at_ < n) throw std::runtime_error("CBOR: truncated");
  }

  Cbor value() {
    const auto first = static_cast<uint8_t>(be(1));
    const int major = first >> 5, info = first & 31;
    if (major == 7) return simple(info);
    if (info == 31) return indefinite(major);
    const uint64_t arg = argument(info);
    switch (major) {
      case 0: return {arg};
      case 1: return {static_cast<int64_t>(-1 - static_cast<int64_t>(arg))};
      case 2: return {take(arg)};
      case 3: {
        const auto b = take(arg);
        return {std::string(b.begin(), b.end())};
      }
      case 4: {
        Cbor::Array a;
        a.reserve(arg);
        for (uint64_t i = 0; i < arg; ++i) a.push_back(value());
        return {std::move(a)};
      }
      case 5: {
        Cbor::Map m;
        m.reserve(arg);
        for (uint64_t i = 0; i < arg; ++i) {
          Cbor k = value();
          m.emplace_back(std::move(k), value());
        }
        return {std::move(m)};
      }
      default: throw std::runtime_error("CBOR: tags are not used by the corpus");
    }
  }

 private:
  uint64_t argument(int info) {
    if (info < 24) return static_cast<uint64_t>(info);
    if (info > 27) throw std::runtime_error("CBOR: bad length");
    return be(1 << (info - 24));
  }
  std::vector<uint8_t> take(uint64_t n) {
    need(n);
    std::vector<uint8_t> out(b_.begin() + static_cast<std::ptrdiff_t>(at_),
                             b_.begin() + static_cast<std::ptrdiff_t>(at_ + n));
    at_ += n;
    return out;
  }
  [[nodiscard]] bool peekBreak() const {
    need(1);
    return b_[at_] == 0xff;
  }
  Cbor indefinite(int major) {
    if (major == 4) {
      Cbor::Array a;
      while (!peekBreak()) a.push_back(value());
      ++at_;
      return {std::move(a)};
    }
    if (major == 5) {
      Cbor::Map m;
      while (!peekBreak()) {
        Cbor k = value();
        m.emplace_back(std::move(k), value());
      }
      ++at_;
      return {std::move(m)};
    }
    throw std::runtime_error("CBOR: indefinite strings are not used by the corpus");
  }
  Cbor simple(int info) {
    switch (info) {
      case 20: return {false};
      case 21: return {true};
      case 22:
      case 23: return {};
      case 25: {  // half precision: exact in a float
        const auto h = static_cast<uint32_t>(be(2));
        const uint32_t sign = (h & 0x8000) << 16, exp = (h >> 10) & 31, frac = h & 0x3ff;
        if (exp == 31) return {std::bit_cast<float>(sign | 0x7f800000 | frac << 13)};
        if (exp != 0) return {std::bit_cast<float>(sign | (exp + 112) << 23 | frac << 13)};
        const float m = static_cast<float>(frac) * 0x1p-24f;
        return {sign ? -m : m};
      }
      case 26: return {std::bit_cast<float>(static_cast<uint32_t>(be(4)))};
      case 27: return {std::bit_cast<double>(be(8))};
      default: throw std::runtime_error("CBOR: unsupported simple value");
    }
  }

  const std::vector<uint8_t>& b_;
  size_t at_ = 0;
};

}  // namespace

int64_t Cbor::integer() const {
  if (const auto* i = std::get_if<int64_t>(&value)) return *i;
  return static_cast<int64_t>(std::get<uint64_t>(value));
}

double Cbor::number() const {
  if (const auto* f = std::get_if<float>(&value)) return *f;
  if (const auto* d = std::get_if<double>(&value)) return *d;
  return static_cast<double>(integer());
}

bool Cbor::has(std::string_view key) const {
  for (const auto& [k, v] : map())
    if (const auto* s = std::get_if<std::string>(&k.value); s && *s == key) return true;
  return false;
}

const Cbor& Cbor::at(std::string_view key) const {
  for (const auto& [k, v] : map())
    if (const auto* s = std::get_if<std::string>(&k.value); s && *s == key) return v;
  throw std::out_of_range("CBOR: no key " + std::string(key));
}

size_t Cbor::size() const {
  if (const auto* a = std::get_if<Array>(&value)) return a->size();
  return map().size();
}

Cbor parseCbor(const std::vector<uint8_t>& bytes) {
  Reader r(bytes);
  Cbor v = r.value();
  if (!r.atEnd()) throw std::runtime_error("CBOR: trailing bytes");
  return v;
}

namespace fixtures {

std::optional<std::filesystem::path> path(std::string_view name) {
  std::filesystem::path p(WA_MLOW_FIXTURE_DIR);
  p /= name;
  if (!std::filesystem::exists(p)) return std::nullopt;
  return p;
}

std::vector<uint8_t> readFile(const std::filesystem::path& p) {
  std::ifstream in(p, std::ios::binary);
  if (!in) throw std::runtime_error("cannot read " + p.string());
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

std::vector<uint8_t> zstdDecompress(const std::vector<uint8_t>& compressed) {
  std::vector<uint8_t> out(compressed.size() * 8 + 65536);
  ZSTD_DStream* s = ZSTD_createDStream();
  ZSTD_initDStream(s);
  ZSTD_inBuffer in{compressed.data(), compressed.size(), 0};
  size_t at = 0;
  for (;;) {
    ZSTD_outBuffer o{out.data() + at, out.size() - at, 0};
    const size_t r = ZSTD_decompressStream(s, &o, &in);
    if (ZSTD_isError(r)) {
      ZSTD_freeDStream(s);
      throw std::runtime_error(std::string("zstd: ") + ZSTD_getErrorName(r));
    }
    at += o.pos;
    if (r == 0 && in.pos == in.size) break;
    if (at == out.size()) out.resize(out.size() * 2);
  }
  ZSTD_freeDStream(s);
  out.resize(at);
  return out;
}

Cbor loadCbor(std::string_view name) {
  const auto p = path(name);
  if (!p) throw std::runtime_error("no fixture " + std::string(name));
  return parseCbor(zstdDecompress(readFile(*p)));
}

std::vector<int16_t> loadRawS16(std::string_view name) {
  const auto p = path(name);
  if (!p) throw std::runtime_error("no fixture " + std::string(name));
  const auto b = readFile(*p);
  std::vector<int16_t> out(b.size() / 2);
  for (size_t i = 0; i < out.size(); ++i)
    out[i] = static_cast<int16_t>(static_cast<uint16_t>(b[2 * i]) | static_cast<uint16_t>(b[2 * i + 1]) << 8);
  return out;
}

std::vector<uint8_t> unhex(std::string_view hex) {
  const auto nibble = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
  std::vector<uint8_t> out(hex.size() / 2);
  for (size_t i = 0; i < out.size(); ++i)
    out[i] = static_cast<uint8_t>(nibble(hex[2 * i]) << 4 | nibble(hex[2 * i + 1]));
  return out;
}

JsonDoc loadJson(std::string_view name) {
  const auto p = path(name);
  if (!p) throw std::runtime_error("no fixture " + std::string(name));
  const auto b = readFile(*p);
  yyjson_doc* d = yyjson_read(reinterpret_cast<const char*>(b.data()), b.size(), 0);
  if (!d) throw std::runtime_error("bad JSON in " + std::string(name));
  return {d, yyjson_doc_free};
}

}  // namespace fixtures
}  // namespace wa::voip::mlow::test
