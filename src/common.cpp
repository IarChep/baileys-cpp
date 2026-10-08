#include "common.h"

#include <array>
#include <cctype>
#include <charconv>
#include <limits>
#include <string>

#if defined(__linux__)
#include <sys/prctl.h>
#elif defined(__APPLE__)
#include <pthread.h>
#endif

namespace wa {
namespace {

constexpr char kStd[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr char kUrl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

std::string b64(const Bytes& data, const char* tbl, bool pad) {
  std::string out;
  out.reserve((data.size() + 2) / 3 * 4);
  size_t i = 0;
  for (; i + 3 <= data.size(); i += 3) {
    uint32_t n = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
    out += tbl[(n >> 18) & 63];
    out += tbl[(n >> 12) & 63];
    out += tbl[(n >> 6) & 63];
    out += tbl[n & 63];
  }
  size_t rem = data.size() - i;
  if (rem == 1) {
    uint32_t n = data[i] << 16;
    out += tbl[(n >> 18) & 63];
    out += tbl[(n >> 12) & 63];
    if (pad) out += "==";
  } else if (rem == 2) {
    uint32_t n = (data[i] << 16) | (data[i + 1] << 8);
    out += tbl[(n >> 18) & 63];
    out += tbl[(n >> 12) & 63];
    out += tbl[(n >> 6) & 63];
    if (pad) out += '=';
  }
  return out;
}

// Decode table: maps a char to its 6-bit value, or 0xFF for invalid/skip.
// Accepts both standard (+/) and url-safe (-_) alphabets.
std::array<uint8_t, 256> makeDecodeTable() {
  std::array<uint8_t, 256> t{};
  t.fill(0xFF);
  for (int i = 0; i < 64; ++i) t[static_cast<uint8_t>(kStd[i])] = i;
  t[static_cast<uint8_t>('-')] = 62;
  t[static_cast<uint8_t>('_')] = 63;
  return t;
}

const std::array<uint8_t, 256>& decodeTable() {
  static const std::array<uint8_t, 256> t = makeDecodeTable();
  return t;
}

}  // namespace

std::string base64Encode(const Bytes& data) { return b64(data, kStd, true); }

std::string base64UrlEncode(const Bytes& data) {
  return b64(data, kUrl, false);  // WhatsApp ?ED= param is unpadded url-safe
}

Bytes base64Decode(const std::string& s) {
  const auto& dt = decodeTable();
  Bytes out;
  out.reserve(s.size() / 4 * 3);
  uint32_t buf = 0;
  int bits = 0;
  for (char c : s) {
    if (c == '=') break;
    uint8_t v = dt[static_cast<uint8_t>(c)];
    if (v == 0xFF) continue;  // skip whitespace / stray chars
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
    }
  }
  return out;
}

std::string toHex(const Bytes& data) {
  static const char* h = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (uint8_t b : data) {
    out += h[b >> 4];
    out += h[b & 0xF];
  }
  return out;
}

Bytes fromHex(const std::string& hex) {
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  Bytes out;
  out.reserve(hex.size() / 2);
  int hi = -1;
  for (char c : hex) {
    int n = nib(c);
    if (n < 0) continue;  // skip non-hex chars
    if (hi < 0) {
      hi = n;
    } else {
      out.push_back(static_cast<uint8_t>((hi << 4) | n));
      hi = -1;
    }
  }
  return out;
}

namespace {
std::string_view skipSpaceAndPlus(std::string_view t, bool& negative) noexcept {
  while (!t.empty() && std::isspace(static_cast<unsigned char>(t.front()))) t.remove_prefix(1);
  negative = false;
  if (!t.empty() && (t.front() == '+' || t.front() == '-')) {
    negative = t.front() == '-';
    t.remove_prefix(1);
  }
  return t;
}
}  // namespace

std::optional<int64_t> parseInt(std::string_view text, int base) noexcept {
  bool negative = false;
  const std::string_view t = skipSpaceAndPlus(text, negative);
  uint64_t magnitude = 0;
  const auto [end, ec] = std::from_chars(t.data(), t.data() + t.size(), magnitude, base);
  if (ec != std::errc() || end == t.data()) return std::nullopt;
  constexpr uint64_t kMax = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
  if (magnitude > kMax + (negative ? 1 : 0)) return std::nullopt;
  if (negative) return magnitude == kMax + 1 ? std::numeric_limits<int64_t>::min() : -static_cast<int64_t>(magnitude);
  return static_cast<int64_t>(magnitude);
}

std::optional<uint64_t> parseUint(std::string_view text, int base) noexcept {
  bool negative = false;
  const std::string_view t = skipSpaceAndPlus(text, negative);
  if (negative) return std::nullopt;
  uint64_t value = 0;
  const auto [end, ec] = std::from_chars(t.data(), t.data() + t.size(), value, base);
  if (ec != std::errc() || end == t.data()) return std::nullopt;
  return value;
}

void setThreadName(const char* name) noexcept {
#if defined(__linux__)
  // prctl instead of pthread_setname_np: the latter is missing from older
  // glibc and some embedded/Android C libraries; PR_SET_NAME names the
  // calling thread everywhere.
  char buf[16] = {};  // the kernel's limit, NUL included
  std::string_view(name).copy(buf, sizeof buf - 1);
  ::prctl(PR_SET_NAME, buf, 0, 0, 0);
#elif defined(__APPLE__)
  pthread_setname_np(name);
#elif defined(_WIN32)
  // SetThreadDescription is Windows 10 1607+; the phone is NT 6.3. Names are
  // for debuggers only.
  (void)name;
#else
  (void)name;
#endif
}

}  // namespace wa
