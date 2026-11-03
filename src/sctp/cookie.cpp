#include "sctp/cookie.h"

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/md.h>

#include <array>
#include <cstdlib>
#include <mutex>

namespace wa::sctp {
namespace {

constexpr size_t kBodyLen = 8 + 4 + 7 * 4 + 2 + 2 + 1, kMacLen = 32;

// One process-wide DRBG (mbedTLS contexts are not thread-safe by themselves).
// A failing entropy source leaves nothing safe to do: abort.
class Rng {
 public:
  Rng() noexcept {
    mbedtls_entropy_init(&entropy_);
    mbedtls_ctr_drbg_init(&drbg_);
    static constexpr unsigned char kPers[] = "baileys-cpp sctp";
    if (mbedtls_ctr_drbg_seed(&drbg_, mbedtls_entropy_func, &entropy_, kPers, sizeof kPers - 1) != 0) std::abort();
  }
  ~Rng() {
    mbedtls_ctr_drbg_free(&drbg_);
    mbedtls_entropy_free(&entropy_);
  }
  Rng(const Rng&) = delete;
  Rng& operator=(const Rng&) = delete;
  void fill(std::span<uint8_t> out) noexcept {
    std::lock_guard lk(mtx_);
    while (!out.empty()) {
      const size_t n = std::min<size_t>(out.size(), MBEDTLS_CTR_DRBG_MAX_REQUEST);
      if (mbedtls_ctr_drbg_random(&drbg_, out.data(), n) != 0) std::abort();
      out = out.subspan(n);
    }
  }

 private:
  std::mutex mtx_;
  mbedtls_entropy_context entropy_;
  mbedtls_ctr_drbg_context drbg_;
};

Rng& rng() noexcept {
  static Rng r;
  return r;
}

const std::array<uint8_t, 32>& secret() noexcept {
  static const auto s = [] {
    std::array<uint8_t, 32> k{};
    fillRandom(k);
    return k;
  }();
  return s;
}

std::array<uint8_t, kMacLen> mac(std::span<const uint8_t> body) noexcept {
  std::array<uint8_t, kMacLen> out{};
  if (mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), secret().data(), secret().size(), body.data(),
                      body.size(), out.data()) != 0)
    std::abort();
  return out;
}

struct Writer {
  uint8_t* p;
  void put(uint64_t v, int bytes) {
    for (int s = 8 * (bytes - 1); s >= 0; s -= 8) *p++ = static_cast<uint8_t>(v >> s);
  }
};
struct Reader {
  const uint8_t* p;
  uint64_t get(int bytes) {
    uint64_t v = 0;
    for (int i = 0; i < bytes; ++i) v = v << 8 | *p++;
    return v;
  }
};

}  // namespace

void fillRandom(std::span<uint8_t> out) noexcept { rng().fill(out); }

uint32_t randomNonZero32() noexcept {
  for (;;) {
    std::array<uint8_t, 4> b{};
    fillRandom(b);
    const uint32_t v = uint32_t{b[0]} << 24 | uint32_t{b[1]} << 16 | uint32_t{b[2]} << 8 | b[3];
    if (v != 0) return v;
  }
}

Bytes sealCookie(const CookieState& s) {
  Bytes out(kBodyLen + kMacLen);
  Writer w{out.data()};
  w.put(static_cast<uint64_t>(s.createdUs), 8);
  for (const uint32_t v : {s.lifetimeMs, s.localTag, s.peerTag, s.localTieTag, s.peerTieTag, s.localInitialTsn,
                           s.peerInitialTsn, s.peerArwnd})
    w.put(v, 4);
  w.put(s.outStreams, 2);
  w.put(s.inStreams, 2);
  w.put(s.peerExtensions, 1);
  const auto m = mac(std::span(out).first(kBodyLen));
  std::copy(m.begin(), m.end(), out.begin() + kBodyLen);
  return out;
}

std::optional<CookieState> openCookie(std::span<const uint8_t> cookie) noexcept {
  if (cookie.size() != kBodyLen + kMacLen) return std::nullopt;
  const auto m = mac(cookie.first(kBodyLen));
  uint8_t diff = 0;  // constant time
  for (size_t i = 0; i < kMacLen; ++i) diff |= static_cast<uint8_t>(m[i] ^ cookie[kBodyLen + i]);
  if (diff != 0) return std::nullopt;
  Reader r{cookie.data()};
  CookieState s;
  s.createdUs = static_cast<int64_t>(r.get(8));
  uint32_t* const u32[] = {&s.lifetimeMs, &s.localTag,        &s.peerTag,        &s.localTieTag,
                           &s.peerTieTag, &s.localInitialTsn, &s.peerInitialTsn, &s.peerArwnd};
  for (uint32_t* v : u32) *v = static_cast<uint32_t>(r.get(4));
  s.outStreams = static_cast<uint16_t>(r.get(2));
  s.inStreams = static_cast<uint16_t>(r.get(2));
  s.peerExtensions = static_cast<uint8_t>(r.get(1));
  return s;
}

}  // namespace wa::sctp
