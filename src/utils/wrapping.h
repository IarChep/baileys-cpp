#pragma once
// Explicit modular arithmetic on unsigned integers - Rust's wrapping_add /
// wrapping_sub / wrapping_mul. Code built with the integer sanitizers
// (src/sctp, src/voip; cmake/BaileysInstrument.cmake) treats every other unsigned
// wrap or narrowing as a bug, so serial numbers (TSN, RTP sequence, ROC)
// and hash/PRNG arithmetic go through these.
#include <concepts>
#include <type_traits>

#if defined(__clang__)
#define WA_WRAPPING_OK [[clang::no_sanitize("unsigned-integer-overflow")]]
#else
#define WA_WRAPPING_OK
#endif

namespace wa::utils {

namespace detail {
// Narrow types are promoted to (signed) int by the language; compute in
// unsigned int and truncate explicitly, so neither signed overflow nor an
// implicit truncation happens.
template <std::unsigned_integral T>
using WrapWide = std::conditional_t<(sizeof(T) < sizeof(unsigned)), unsigned, T>;
}  // namespace detail

template <std::unsigned_integral T>
WA_WRAPPING_OK [[nodiscard]] constexpr T wrappingAdd(T a, T b) noexcept {
  using W = detail::WrapWide<T>;
  return static_cast<T>(static_cast<W>(a) + static_cast<W>(b));
}

template <std::unsigned_integral T>
WA_WRAPPING_OK [[nodiscard]] constexpr T wrappingSub(T a, T b) noexcept {
  using W = detail::WrapWide<T>;
  return static_cast<T>(static_cast<W>(a) - static_cast<W>(b));
}

template <std::unsigned_integral T>
WA_WRAPPING_OK [[nodiscard]] constexpr T wrappingMul(T a, T b) noexcept {
  using W = detail::WrapWide<T>;
  return static_cast<T>(static_cast<W>(a) * static_cast<W>(b));
}

}  // namespace wa::utils
