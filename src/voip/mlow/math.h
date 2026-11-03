#pragma once
// Deterministic transcendentals: what the Rust reference build gets from glibc,
// the same bits on every platform. sqrt/floor/ceil/round/abs stay std::
// (IEEE-exact everywhere). Never <cmath> for anything below in src/voip/mlow.
//
// Inventory: the libm imports of the release build (`nm -D mlow_ref`), which is
// not what the Rust source says, because LLVM rewrites calls:
//   f32 expf exp2f logf log2f log10f powf sinf cosf sincosf tanhf; f64 cos.
//   Port                                  Rust                      Sites
//   m::exp2f(x)                           2.0f32.powf(x)            build_celp_tables
//   m::sincosf(x, s, c)                   x.sin() and x.cos()       lsf_quant_core, Fft{Scratch,Twiddles}::new
//   m::cos (double)                       a.cos(), a: f64           nlsf2a, gen_cos_row
//   m::log2f log10f expf logf powf tanhf  as written                see the Rust at the port site
// exp10f is not imported: 10.0f32.powf(x) stays powf.
//
// glibc 2.44 takes expf/exp2f/logf/log2f/powf/sinf/cosf/sincosf from ARM
// optimized-routines and log10f/tanhf from CORE-MATH (correctly rounded); math.cpp
// ports those. m::cos (f64) is the platform's own: glibc's (IBM, LGPL) is not correctly
// rounded and only calling it matches the Rust build, which calls it too. That one function
// is therefore bit-identical with Rust per platform, not across platforms.

namespace wa::voip::mlow::m {

float expf(float x) noexcept;
float exp2f(float x) noexcept;
float logf(float x) noexcept;
float log2f(float x) noexcept;
float log10f(float x) noexcept;
float powf(float x, float y) noexcept;
float sinf(float x) noexcept;
float cosf(float x) noexcept;
void sincosf(float x, float& s, float& c) noexcept;
float tanhf(float x) noexcept;
double cos(double x) noexcept;

// False if the build fuses multiply-add (see CMakeLists.txt).
bool fpIsStrict() noexcept;

}  // namespace wa::voip::mlow::m
