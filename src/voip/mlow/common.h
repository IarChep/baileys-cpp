#pragma once
// What the port needs to keep Rust's semantics where C++ differs.
#include <cmath>
#include <cstdint>
#include <limits>

namespace wa::voip::mlow {

// Rust `x as i32`: truncation toward zero, saturating, NaN -> 0 (a bare static_cast is UB out of range).
template <class F>
constexpr int32_t rustCastI32(F x) noexcept {
  if (x != x) return 0;
  if (x <= static_cast<F>(std::numeric_limits<int32_t>::min())) return std::numeric_limits<int32_t>::min();
  if (x >= static_cast<F>(2147483648.0)) return std::numeric_limits<int32_t>::max();
  return static_cast<int32_t>(x);
}

// Rust f32::max / f32::min: the other operand when one is NaN (std::fmax/fmin), kept as named calls
// so the port reads like the source.
inline float rustMax(float a, float b) noexcept { return std::fmax(a, b); }
inline float rustMin(float a, float b) noexcept { return std::fmin(a, b); }

}  // namespace wa::voip::mlow
