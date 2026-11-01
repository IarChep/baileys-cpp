#pragma once
// Serial-number arithmetic (RFC 1982) for TSN (32-bit), SSN (16-bit) and MID.
// The half-way case (distance exactly 2^(n-1)) is undefined in RFC 1982;
// here it is "not less" in both directions.
#include <cstdint>
#include <type_traits>

#include "utils/wrapping.h"

namespace wa::sctp {

template <class T>
  requires std::is_unsigned_v<T>
[[nodiscard]] constexpr bool serialLess(T a, T b) noexcept {
  constexpr T half = T(1) << (sizeof(T) * 8 - 1);
  const T d = utils::wrappingSub(b, a);
  return d != 0 && d < half;
}

[[nodiscard]] constexpr bool tsnLess(uint32_t a, uint32_t b) noexcept { return serialLess(a, b); }
[[nodiscard]] constexpr bool tsnLessEq(uint32_t a, uint32_t b) noexcept { return a == b || serialLess(a, b); }
[[nodiscard]] constexpr bool ssnLess(uint16_t a, uint16_t b) noexcept { return serialLess(a, b); }
// b - a for b at or after a (modulo 2^32).
[[nodiscard]] constexpr uint32_t tsnDistance(uint32_t a, uint32_t b) noexcept { return utils::wrappingSub(b, a); }
[[nodiscard]] constexpr uint32_t tsnNext(uint32_t t, uint32_t n = 1) noexcept { return utils::wrappingAdd(t, n); }

}  // namespace wa::sctp
