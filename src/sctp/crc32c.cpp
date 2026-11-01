#include "sctp/crc32c.h"

#include <array>
#include <bit>
#include <cstring>

#if defined(__x86_64__) || defined(__i386__)
#include <nmmintrin.h>
#define WA_CRC32C_X86 1
#elif defined(__aarch64__) && defined(__linux__)
#include <arm_acle.h>
#include <sys/auxv.h>
#ifndef HWCAP_CRC32
#define HWCAP_CRC32 (1 << 7)
#endif
#define WA_CRC32C_ARM 1
#endif

namespace wa::sctp {
namespace {

constexpr uint32_t kPoly = 0x82f63b78;  // reflected Castagnoli

consteval std::array<std::array<uint32_t, 256>, 8> makeTables() {
  std::array<std::array<uint32_t, 256>, 8> t{};
  for (uint32_t i = 0; i < 256; ++i) {
    uint32_t c = i;
    for (int k = 0; k < 8; ++k) c = (c >> 1) ^ ((c & 1) ? kPoly : 0);
    t[0][i] = c;
  }
  for (size_t s = 1; s < 8; ++s)
    for (size_t i = 0; i < 256; ++i) t[s][i] = (t[s - 1][i] >> 8) ^ t[0][t[s - 1][i] & 0xff];
  return t;
}
constexpr auto kTables = makeTables();

uint32_t softwareUpdate(uint32_t crc, const uint8_t* p, size_t n) noexcept {
  while (n >= 8) {
    uint32_t lo, hi;
    std::memcpy(&lo, p, 4);
    std::memcpy(&hi, p + 4, 4);
    if constexpr (std::endian::native == std::endian::big) {
      lo = std::byteswap(lo);
      hi = std::byteswap(hi);
    }
    lo ^= crc;
    crc = kTables[7][lo & 0xff] ^ kTables[6][(lo >> 8) & 0xff] ^ kTables[5][(lo >> 16) & 0xff] ^ kTables[4][lo >> 24] ^
          kTables[3][hi & 0xff] ^ kTables[2][(hi >> 8) & 0xff] ^ kTables[1][(hi >> 16) & 0xff] ^ kTables[0][hi >> 24];
    p += 8;
    n -= 8;
  }
  for (; n > 0; --n) crc = (crc >> 8) ^ kTables[0][(crc ^ *p++) & 0xff];
  return crc;
}

#if WA_CRC32C_X86
[[gnu::target("sse4.2")]] uint32_t hardwareUpdate(uint32_t crc, const uint8_t* p, size_t n) noexcept {
#if defined(__x86_64__)
  uint64_t c = crc;
  while (n >= 8) {
    uint64_t v;
    std::memcpy(&v, p, 8);
    c = _mm_crc32_u64(c, v);
    p += 8;
    n -= 8;
  }
  crc = static_cast<uint32_t>(c);
#endif
  for (; n > 0; --n) crc = _mm_crc32_u8(crc, *p++);
  return crc;
}
bool detectHardware() noexcept { return __builtin_cpu_supports("sse4.2"); }
#elif WA_CRC32C_ARM
[[gnu::target("+crc")]] uint32_t hardwareUpdate(uint32_t crc, const uint8_t* p, size_t n) noexcept {
  while (n >= 8) {
    uint64_t v;
    std::memcpy(&v, p, 8);
    crc = __crc32cd(crc, v);
    p += 8;
    n -= 8;
  }
  for (; n > 0; --n) crc = __crc32cb(crc, *p++);
  return crc;
}
bool detectHardware() noexcept { return (getauxval(AT_HWCAP) & HWCAP_CRC32) != 0; }
#else
uint32_t hardwareUpdate(uint32_t crc, const uint8_t* p, size_t n) noexcept { return softwareUpdate(crc, p, n); }
bool detectHardware() noexcept { return false; }
#endif

}  // namespace

bool crc32cHasHardware() noexcept {
  static const bool has = detectHardware();
  return has;
}

uint32_t crc32cSoftware(std::span<const uint8_t> d) noexcept { return ~softwareUpdate(~0u, d.data(), d.size()); }

uint32_t crc32cExtend(uint32_t crc, std::span<const uint8_t> d) noexcept {
  // ponytail: one CRC stream; interleave three if a profile ever shows it hot
  // (packets are <= 1200 bytes: a few hundred cycles each).
  return crc32cHasHardware() ? ~hardwareUpdate(~crc, d.data(), d.size()) : ~softwareUpdate(~crc, d.data(), d.size());
}

uint32_t crc32c(std::span<const uint8_t> d) noexcept { return crc32cExtend(0, d); }

}  // namespace wa::sctp
