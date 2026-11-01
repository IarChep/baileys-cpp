// Ports, for the reasons in math.h. The code keeps the upstream evaluation order,
// on the non-FMA, no-rounding-instruction paths, which is what every platform has;
// errno and fenv handling is dropped (Rust reads neither).
//   expf exp2f logf log2f powf sinf cosf sincosf: ARM optimized-routines @ 2ee4b0d,
//     math/ (MIT OR Apache-2.0 WITH LLVM-exception; LICENSE-optimized-routines).
//   log10f tanhf: CORE-MATH @ a3fe413, src/binary32 (MIT; LICENSE-core-math).
// ARM's unsigned arithmetic wraps on purpose: not for the integer sanitizers.
#include "voip/mlow/math.h"

#include <bit>
#include <cfloat>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>

#ifdef __FAST_MATH__
#error "MLow needs strict floating point"
#endif
static_assert(FLT_EVAL_METHOD == 0, "x87 excess precision breaks bit-exactness");
static_assert(std::numeric_limits<float>::is_iec559 && std::numeric_limits<double>::is_iec559);

namespace wa::voip::mlow::m {
namespace {

uint32_t bits(float x) { return std::bit_cast<uint32_t>(x); }
uint64_t bits(double x) { return std::bit_cast<uint64_t>(x); }
float toFloat(uint32_t b) { return std::bit_cast<float>(b); }
double toDouble(uint64_t b) { return std::bit_cast<double>(b); }
uint32_t top12(float x) { return bits(x) >> 20; }
uint32_t abstop12(float x) { return top12(x) & 0x7ff; }
float invalid(float x) { return (x - x) / (x - x); }
float withSign(float magnitude, bool negative) { return negative ? -magnitude : magnitude; }

struct InvcLogc {
  double invc, logc;
};

constexpr InvcLogc kLogfTab[16] = {
    {0x1.661ec79f8f3bep+0, -0x1.57bf7808caadep-2}, {0x1.571ed4aaf883dp+0, -0x1.2bef0a7c06ddbp-2},
    {0x1.49539f0f010bp+0, -0x1.01eae7f513a67p-2},  {0x1.3c995b0b80385p+0, -0x1.b31d8a68224e9p-3},
    {0x1.30d190c8864a5p+0, -0x1.6574f0ac07758p-3}, {0x1.25e227b0b8eap+0, -0x1.1aa2bc79c81p-3},
    {0x1.1bb4a4a1a343fp+0, -0x1.a4e76ce8c0e5ep-4}, {0x1.12358f08ae5bap+0, -0x1.1973c5a611cccp-4},
    {0x1.0953f419900a7p+0, -0x1.252f438e10c1ep-5}, {0x1p+0, 0x0p+0},
    {0x1.e608cfd9a47acp-1, 0x1.aa5aa5df25984p-5},  {0x1.ca4b31f026aap-1, 0x1.c5e53aa362eb4p-4},
    {0x1.b2036576afce6p-1, 0x1.526e57720db08p-3},  {0x1.9c2d163a1aa2dp-1, 0x1.bc2860d22477p-3},
    {0x1.886e6037841edp-1, 0x1.1058bc8a07ee1p-2},  {0x1.767dcf5534862p-1, 0x1.4043057b6ee09p-2},
};
constexpr InvcLogc kLog2fTab[16] = {
    {0x1.661ec79f8f3bep+0, -0x1.efec65b963019p-2}, {0x1.571ed4aaf883dp+0, -0x1.b0b6832d4fca4p-2},
    {0x1.49539f0f010bp+0, -0x1.7418b0a1fb77bp-2},  {0x1.3c995b0b80385p+0, -0x1.39de91a6dcf7bp-2},
    {0x1.30d190c8864a5p+0, -0x1.01d9bf3f2b631p-2}, {0x1.25e227b0b8eap+0, -0x1.97c1d1b3b7afp-3},
    {0x1.1bb4a4a1a343fp+0, -0x1.2f9e393af3c9fp-3}, {0x1.12358f08ae5bap+0, -0x1.960cbbf788d5cp-4},
    {0x1.0953f419900a7p+0, -0x1.a6f9db6475fcep-5}, {0x1p+0, 0x0p+0},
    {0x1.e608cfd9a47acp-1, 0x1.338ca9f24f53dp-4},  {0x1.ca4b31f026aap-1, 0x1.476a9543891bap-3},
    {0x1.b2036576afce6p-1, 0x1.e840b4ac4e4d2p-3},  {0x1.9c2d163a1aa2dp-1, 0x1.40645f0c6651cp-2},
    {0x1.886e6037841edp-1, 0x1.88e9c2c1b9ff8p-2},  {0x1.767dcf5534862p-1, 0x1.ce0a44eb17bccp-2},
};
constexpr InvcLogc kPowfTab[16] = {
    {0x1.661ec79f8f3bep+0, -0x1.efec65b963019p-2}, {0x1.571ed4aaf883dp+0, -0x1.b0b6832d4fca4p-2},
    {0x1.49539f0f010bp+0, -0x1.7418b0a1fb77bp-2},  {0x1.3c995b0b80385p+0, -0x1.39de91a6dcf7bp-2},
    {0x1.30d190c8864a5p+0, -0x1.01d9bf3f2b631p-2}, {0x1.25e227b0b8eap+0, -0x1.97c1d1b3b7afp-3},
    {0x1.1bb4a4a1a343fp+0, -0x1.2f9e393af3c9fp-3}, {0x1.12358f08ae5bap+0, -0x1.960cbbf788d5cp-4},
    {0x1.0953f419900a7p+0, -0x1.a6f9db6475fcep-5}, {0x1p+0, 0x0p+0},
    {0x1.e608cfd9a47acp-1, 0x1.338ca9f24f53dp-4},  {0x1.ca4b31f026aap-1, 0x1.476a9543891bap-3},
    {0x1.b2036576afce6p-1, 0x1.e840b4ac4e4d2p-3},  {0x1.9c2d163a1aa2dp-1, 0x1.40645f0c6651cp-2},
    {0x1.886e6037841edp-1, 0x1.88e9c2c1b9ff8p-2},  {0x1.767dcf5534862p-1, 0x1.ce0a44eb17bccp-2},
};
constexpr uint64_t kExp2fTab[32] = {
    0x3ff0000000000000, 0x3fefd9b0d3158574, 0x3fefb5586cf9890f, 0x3fef9301d0125b51, 0x3fef72b83c7d517b,
    0x3fef54873168b9aa, 0x3fef387a6e756238, 0x3fef1e9df51fdee1, 0x3fef06fe0a31b715, 0x3feef1a7373aa9cb,
    0x3feedea64c123422, 0x3feece086061892d, 0x3feebfdad5362a27, 0x3feeb42b569d4f82, 0x3feeab07dd485429,
    0x3feea47eb03a5585, 0x3feea09e667f3bcd, 0x3fee9f75e8ec5f74, 0x3feea11473eb0187, 0x3feea589994cce13,
    0x3feeace5422aa0db, 0x3feeb737b0cdc5e5, 0x3feec49182a3f090, 0x3feed503b23e255d, 0x3feee89f995ad3ad,
    0x3feeff76f2fb5e47, 0x3fef199bdd85529c, 0x3fef3720dcef9069, 0x3fef5818dcfba487, 0x3fef7c97337b9b5f,
    0x3fefa4afa2a490da, 0x3fefd0765b6e4540,
};

// exp2f_data with N = 32.
constexpr int kExpBits = 5;
constexpr uint64_t kExpN = 1u << kExpBits;
constexpr double kExpShiftScaled = 0x1.8p+52 / kExpN, kExpShift = 0x1.8p+52;
constexpr double kExpPoly[3] = {0x1.c6af84b912394p-5, 0x1.ebfce50fac4f3p-3, 0x1.62e42ff0c52d6p-1};
constexpr double kInvLn2N = 0x1.71547652b82fep+0 * kExpN;
constexpr double kExpPolyScaled[3] = {0x1.c6af84b912394p-5 / kExpN / kExpN / kExpN,
                                      0x1.ebfce50fac4f3p-3 / kExpN / kExpN, 0x1.62e42ff0c52d6p-1 / kExpN};

// s * (C0*r^3 + C1*r^2 + C2*r + 1), with s = 2^(k/N) from the table.
float expTail(uint64_t ki, uint64_t signedKi, double r, const double* c) {
  uint64_t t = kExp2fTab[ki % kExpN];
  t += signedKi << (52 - kExpBits);
  const double s = toDouble(t);
  const double z = c[0] * r + c[1];
  const double r2 = r * r;
  double y = c[2] * r + 1;
  y = z * r2 + y;
  y = y * s;
  return static_cast<float>(y);
}

// x = 2^k z, z in [OFF, 2*OFF] and exact: the table index, k and z.
constexpr uint32_t kOff = 0x3f330000, kTabBits = 4;

}  // namespace

float expf(float x) noexcept {
  const double xd = x;
  const uint32_t abstop = top12(x) & 0x7ff;
  if (abstop >= top12(88.0f)) [[unlikely]] {
    if (bits(x) == bits(-HUGE_VALF)) return 0.0f;
    if (abstop >= top12(HUGE_VALF)) return x + x;
    if (x > 0x1.62e42ep6f) return HUGE_VALF;
    if (x < -0x1.9fe368p6f) return 0.0f;
    if (x < -0x1.9d1d9ep6f) return 0x1p-149f;
  }
  const double z = kInvLn2N * xd;
  double kd = z + kExpShift;
  const uint64_t ki = bits(kd);
  kd -= kExpShift;
  return expTail(ki, ki, z - kd, kExpPolyScaled);
}

float exp2f(float x) noexcept {
  const double xd = x;
  const uint32_t abstop = top12(x) & 0x7ff;
  if (abstop >= top12(128.0f)) [[unlikely]] {
    if (bits(x) == bits(-HUGE_VALF)) return 0.0f;
    if (abstop >= top12(HUGE_VALF)) return x + x;
    if (x > 0.0f) return HUGE_VALF;
    if (x <= -150.0f) return 0.0f;
    if (x < -149.0f) return 0x1p-149f;
  }
  double kd = xd + kExpShiftScaled;
  const uint64_t ki = bits(kd);
  kd -= kExpShiftScaled;
  return expTail(ki, ki, xd - kd, kExpPoly);
}

namespace {

// The shared head of logf and log2f; nullopt-free: sets `out` for the special cases.
bool logSpecial(float x, uint32_t& ix, float& out) {
  if (ix - 0x00800000 >= 0x7f800000 - 0x00800000) [[unlikely]] {
    if (ix * 2 == 0) {
      out = -HUGE_VALF;
      return true;
    }
    if (ix == 0x7f800000) {
      out = x;
      return true;
    }
    if ((ix & 0x80000000) || ix * 2 >= 0xff000000) {
      out = invalid(x);
      return true;
    }
    ix = bits(x * 0x1p23f);  // subnormal: normalize
    ix -= 23 << 23;
  }
  return false;
}

}  // namespace

float logf(float x) noexcept {
  static constexpr double kLn2 = 0x1.62e42fefa39efp-1;
  static constexpr double kA[3] = {-0x1.00ea348b88334p-2, 0x1.5575b0be00b6ap-2, -0x1.ffffef20a4123p-2};
  uint32_t ix = bits(x);
  if (ix == 0x3f800000) [[unlikely]]
    return 0;
  float special = 0;
  if (logSpecial(x, ix, special)) return special;

  const uint32_t tmp = ix - kOff;
  const uint32_t i = (tmp >> (23 - kTabBits)) % (1u << kTabBits);
  const int k = static_cast<int32_t>(tmp) >> 23;
  const uint32_t iz = ix - (tmp & 0xff800000);
  const double invc = kLogfTab[i].invc, logc = kLogfTab[i].logc;
  const double z = toFloat(iz);

  const double r = z * invc - 1;
  const double y0 = logc + static_cast<double>(k) * kLn2;
  const double r2 = r * r;
  double y = kA[1] * r + kA[2];
  y = kA[0] * r2 + y;
  y = y * r2 + (y0 + r);
  return static_cast<float>(y);
}

float log2f(float x) noexcept {
  static constexpr double kA[4] = {-0x1.712b6f70a7e4dp-2, 0x1.ecabf496832ep-2, -0x1.715479ffae3dep-1,
                                   0x1.715475f35c8b8p0};
  uint32_t ix = bits(x);
  if (ix == 0x3f800000) [[unlikely]]
    return 0;
  float special = 0;
  if (logSpecial(x, ix, special)) return special;

  const uint32_t tmp = ix - kOff;
  const uint32_t i = (tmp >> (23 - kTabBits)) % (1u << kTabBits);
  const uint32_t top = tmp & 0xff800000;
  const uint32_t iz = ix - top;
  const int k = static_cast<int32_t>(tmp) >> 23;
  const double invc = kLog2fTab[i].invc, logc = kLog2fTab[i].logc;
  const double z = toFloat(iz);

  const double r = z * invc - 1;
  const double y0 = logc + static_cast<double>(k);
  const double r2 = r * r;
  double y = kA[1] * r + kA[2];
  y = kA[0] * r2 + y;
  const double p = kA[3] * r + y0;
  y = y * r2 + p;
  return static_cast<float>(y);
}

namespace {

// 0 not an integer, 1 odd, 2 even. iy: a non-zero finite float.
int checkInt(uint32_t iy) {
  const int e = iy >> 23 & 0xff;
  if (e < 0x7f) return 0;
  if (e > 0x7f + 23) return 2;
  if (iy & ((1u << (0x7f + 23 - e)) - 1)) return 0;
  if (iy & (1u << (0x7f + 23 - e))) return 1;
  return 2;
}

bool zeroInfNan(uint32_t ix) { return 2 * ix - 1 >= 2u * 0x7f800000 - 1; }
bool isSignaling(float x) { return 2 * (bits(x) ^ 0x00400000) > 2u * 0x7fc00000; }

double powLog2(uint32_t ix) {
  static constexpr double kA[5] = {0x1.27616c9496e0bp-2, -0x1.71969a075c67ap-2, 0x1.ec70a6ca7baddp-2,
                                   -0x1.7154748bef6c8p-1, 0x1.71547652ab82bp0};
  const uint32_t tmp = ix - kOff;
  const uint32_t i = (tmp >> (23 - kTabBits)) % (1u << kTabBits);
  const uint32_t top = tmp & 0xff800000;
  const uint32_t iz = ix - top;
  const int k = static_cast<int32_t>(top) >> 23;
  const double invc = kPowfTab[i].invc, logc = kPowfTab[i].logc;
  const double z = toFloat(iz);

  const double r = z * invc - 1;
  const double y0 = logc + static_cast<double>(k);
  const double r2 = r * r;
  double y = kA[0] * r + kA[1];
  const double p = kA[2] * r + kA[3];
  const double r4 = r2 * r2;
  double q = kA[4] * r + y0;
  q = p * r2 + q;
  y = y * r4 + q;
  return y;
}

}  // namespace

float powf(float x, float y) noexcept {
  static constexpr uint32_t kSignBias = 1u << (kExpBits + 11);
  uint32_t signBias = 0;
  uint32_t ix = bits(x);
  const uint32_t iy = bits(y);
  if (ix - 0x00800000 >= 0x7f800000 - 0x00800000 || zeroInfNan(iy)) [[unlikely]] {
    if (zeroInfNan(iy)) {
      if (2 * iy == 0) return isSignaling(x) ? x + y : 1.0f;
      if (ix == 0x3f800000) return isSignaling(y) ? x + y : 1.0f;
      if (2 * ix > 2u * 0x7f800000 || 2 * iy > 2u * 0x7f800000) return x + y;
      if (2 * ix == 2 * 0x3f800000) return 1.0f;
      if ((2 * ix < 2 * 0x3f800000) == !(iy & 0x80000000)) return 0.0f;  // |x|<1, y=inf or |x|>1, y=-inf
      return y * y;
    }
    if (zeroInfNan(ix)) {
      float x2 = x * x;
      if (ix & 0x80000000 && checkInt(iy) == 1) x2 = -x2;
      return iy & 0x80000000 ? 1 / x2 : x2;
    }
    if (ix & 0x80000000) {  // finite x < 0
      const int yint = checkInt(iy);
      if (yint == 0) return invalid(x);
      if (yint == 1) signBias = kSignBias;
      ix &= 0x7fffffff;
    }
    if (ix < 0x00800000) {  // subnormal: exponent becomes negative
      ix = bits(x * 0x1p23f);
      ix &= 0x7fffffff;
      ix -= 23 << 23;
    }
  }
  const double ylogx = static_cast<double>(y) * powLog2(ix);

  if ((bits(ylogx) >> 47 & 0xffff) >= bits(126.0) >> 47) [[unlikely]] {
    if (ylogx <= -150.0) return withSign(0.0f, signBias != 0);
    if (ylogx < -149.0) return withSign(0x1p-149f, signBias != 0);
    if (ylogx > 0x1.fffffffa3aae2p+6) {
      if (ylogx > 0x1.fffffffd1d571p+6) return withSign(HUGE_VALF, signBias != 0);
      return withSign(0x1.fffffep127f, signBias != 0);
    }
  }
  double kd = ylogx + kExpShiftScaled;
  const uint64_t ki = bits(kd);
  kd -= kExpShiftScaled;
  return expTail(ki, ki + signBias, ylogx - kd, kExpPoly);
}

namespace {

constexpr double kPi63 = 0x1.921FB54442D18p-62;  // 2*pi * 2^-64
constexpr float kPio4f = 0x1.921FB6p-1f;

struct SinCos {
  double sign[4];  // of sine in quadrants 0..3
  double hpiInv;   // 2/pi * 2^24
  double hpi;      // pi/2
  double c0, c1, c2, c3, c4;
  double s1, s2, s3;
};

// The cosine polynomial is negated in the second entry.
constexpr SinCos kSinCos[2] = {
    {{1.0, -1.0, -1.0, 1.0},
     0x1.45F306DC9C883p+23,
     0x1.921FB54442D18p0,
     0x1p0,
     -0x1.ffffffd0c621cp-2,
     0x1.55553e1068f19p-5,
     -0x1.6c087e89a359dp-10,
     0x1.99343027bf8c3p-16,
     -0x1.555545995a603p-3,
     0x1.1107605230bc4p-7,
     -0x1.994eb3774cf24p-13},
    {{1.0, -1.0, -1.0, 1.0},
     0x1.45F306DC9C883p+23,
     0x1.921FB54442D18p0,
     -0x1p0,
     0x1.ffffffd0c621cp-2,
     -0x1.55553e1068f19p-5,
     0x1.6c087e89a359dp-10,
     -0x1.99343027bf8c3p-16,
     -0x1.555545995a603p-3,
     0x1.1107605230bc4p-7,
     -0x1.994eb3774cf24p-13},
};

constexpr uint32_t kInvPio4[24] = {0xa2,       0xa2f9,     0xa2f983,   0xa2f9836e, 0xf9836e4e, 0x836e4e44,
                                   0x6e4e4415, 0x4e441529, 0x441529fc, 0x1529fc27, 0x29fc2757, 0xfc2757d1,
                                   0x2757d1f5, 0x57d1f534, 0xd1f534dd, 0xf534ddc0, 0x34ddc0db, 0xddc0db62,
                                   0xc0db6295, 0xdb629599, 0x6295993c, 0x95993c43, 0x993c4390, 0x3c439041};

float sinfPoly(double x, double x2, const SinCos* p, int n) {
  if ((n & 1) == 0) {
    const double x3 = x * x2;
    const double s1 = p->s2 + x2 * p->s3;
    const double x7 = x3 * x2;
    const double s = x + x3 * p->s1;
    return static_cast<float>(s + x7 * s1);
  }
  const double x4 = x2 * x2;
  const double c2 = p->c3 + x2 * p->c4;
  const double c1 = p->c0 + x2 * p->c1;
  const double x6 = x4 * x2;
  const double c = c1 + x4 * p->c2;
  return static_cast<float>(c + x6 * c2);
}

void sincosfPoly(double x, double x2, const SinCos* p, int n, float& sinOut, float& cosOut) {
  const double x4 = x2 * x2;
  const double x3 = x2 * x;
  const double c2 = p->c3 + x2 * p->c4;
  const double s1 = p->s2 + x2 * p->s3;
  float& sinp = n & 1 ? cosOut : sinOut;  // odd quadrant: swapped
  float& cosp = n & 1 ? sinOut : cosOut;
  const double c1 = p->c0 + x2 * p->c1;
  const double x5 = x3 * x2;
  const double x6 = x4 * x2;
  const double s = x + x3 * p->s1;
  const double c = c1 + x4 * p->c2;
  sinp = static_cast<float>(s + x5 * s1);
  cosp = static_cast<float>(c + x6 * c2);
}

double reduceFast(double x, const SinCos* p, int& np) {
  const double r = x * p->hpiInv;
  const int n = (static_cast<int32_t>(r) + 0x800000) >> 24;
  np = n;
  return x - n * p->hpi;
}

double reduceLarge(uint32_t xi, int& np) {
  const uint32_t* arr = &kInvPio4[(xi >> 26) & 15];
  const int shift = (xi >> 23) & 7;
  xi = (xi & 0xffffff) | 0x800000;
  xi <<= shift;

  uint64_t res0 = xi * arr[0];
  const uint64_t res1 = static_cast<uint64_t>(xi) * arr[4];
  const uint64_t res2 = static_cast<uint64_t>(xi) * arr[8];
  res0 = (res2 >> 32) | (res0 << 32);
  res0 += res1;

  const uint64_t n = (res0 + (1ull << 61)) >> 62;
  res0 -= n << 62;
  const double x = static_cast<double>(static_cast<int64_t>(res0));
  np = static_cast<int>(n);
  return x * kPi63;
}

// Past pi/4: reduces and picks the sign and the polynomial. The quadrant comes back in n.
double reduce(float y, double x, const SinCos*& p, double& s, int& n) {
  if (abstop12(y) < abstop12(120.0f)) [[likely]] {
    x = reduceFast(x, p, n);
    s = p->sign[static_cast<unsigned>(n) & 3];
    if (n & 2) p = &kSinCos[1];
    return x;
  }
  const uint32_t xi = bits(y);
  const int sign = static_cast<int>(xi >> 31);
  x = reduceLarge(xi, n);
  s = p->sign[static_cast<unsigned>(n + sign) & 3];
  if ((n + sign) & 2) p = &kSinCos[1];
  return x;
}

}  // namespace

float sinf(float y) noexcept {
  double x = y;
  const SinCos* p = &kSinCos[0];
  if (abstop12(y) < abstop12(kPio4f)) {
    if (abstop12(y) < abstop12(0x1p-12f)) [[unlikely]]
      return y;
    return sinfPoly(x, x * x, p, 0);
  }
  if (abstop12(y) >= abstop12(HUGE_VALF)) return invalid(y);
  double s = 0;
  int n = 0;
  x = reduce(y, x, p, s, n);
  return sinfPoly(x * s, x * x, p, n);
}

float cosf(float y) noexcept {
  double x = y;
  const SinCos* p = &kSinCos[0];
  if (abstop12(y) < abstop12(kPio4f)) {
    if (abstop12(y) < abstop12(0x1p-12f)) [[unlikely]]
      return 1.0f;
    return sinfPoly(x, x * x, p, 1);
  }
  if (abstop12(y) >= abstop12(HUGE_VALF)) return invalid(y);
  double s = 0;
  int n = 0;
  x = reduce(y, x, p, s, n);
  return sinfPoly(x * s, x * x, p, n ^ 1);
}

void sincosf(float y, float& sinOut, float& cosOut) noexcept {
  double x = y;
  const SinCos* p = &kSinCos[0];
  if (abstop12(y) < abstop12(kPio4f)) {
    if (abstop12(y) < abstop12(0x1p-12f)) [[unlikely]] {
      sinOut = y;
      cosOut = 1.0f;
      return;
    }
    sincosfPoly(x, x * x, p, 0, sinOut, cosOut);
    return;
  }
  if (abstop12(y) >= abstop12(HUGE_VALF)) {
    sinOut = cosOut = y - y;
    return;
  }
  double s = 0;
  int n = 0;
  x = reduce(y, x, p, s, n);
  sincosfPoly(x * s, x * x, p, n, sinOut, cosOut);
}

float tanhf(float x) noexcept {
  const double z = x;
  const uint32_t ux = bits(x);
  const uint32_t e = (ux >> 23) & 0xff;
  if (e == 0xff) [[unlikely]] {
    if (ux << 9) return x + x;
    return ux >> 31 ? -1.0f : 1.0f;
  }
  if (e < 115) [[unlikely]] {    // |x| < 2^-13
    if (e < 102) [[unlikely]] {  // |x| < 2^-26
      if ((ux << 1) == 0) [[unlikely]]
        return x;
      return std::fma(-x, std::fabs(x), x);
    }
    const float x2 = x * x;
    return std::fma(x, -0x1.555556p-2f * x2, x);
  }
  if ((ux << 1) > (0x41102cb3u << 1)) return std::copysign(1.0f, x) - std::copysign(0x1p-25f, x);
  const double z2 = z * z, z4 = z2 * z2, z8 = z4 * z4;
  static constexpr double cn[] = {0x1p+0,
                                  0x1.30877b8b72d33p-3,
                                  0x1.694aa09ae9e5ep-8,
                                  0x1.4101377abb729p-14,
                                  0x1.e0392b1db0018p-22,
                                  0x1.2533756e546f7p-30,
                                  0x1.d62e5abe6ae8ap-41,
                                  0x1.b06be534182dep-54};
  static constexpr double cd[] = {0x1p+0,
                                  0x1.ed99131b0ebeap-2,
                                  0x1.0d27ed6c95a69p-5,
                                  0x1.7cbdaca0e9fccp-11,
                                  0x1.b4e60b892578ep-18,
                                  0x1.a6f707c5c71abp-26,
                                  0x1.35a8b6e2cd94cp-35,
                                  0x1.ca8230677aa01p-47};
  double n0 = cn[0] + z2 * cn[1], n2 = cn[2] + z2 * cn[3], n4 = cn[4] + z2 * cn[5], n6 = cn[6] + z2 * cn[7];
  n0 += z4 * n2;
  n4 += z4 * n6;
  n0 += z8 * n4;
  double d0 = cd[0] + z2 * cd[1], d2 = cd[2] + z2 * cd[3], d4 = cd[4] + z2 * cd[5], d6 = cd[6] + z2 * cd[7];
  d0 += z4 * d2;
  d4 += z4 * d6;
  d0 += z8 * d4;
  return static_cast<float>(z * n0 / d0);
}

float log10f(float x) noexcept {
  // Reciprocals of 1+i/64, rounded to 29 bits.
  static constexpr double tr[] = {
      0x1p+0,         0x1.f81f82p-1,  0x1.f07c1fp-1,  0x1.e9131acp-1, 0x1.e1e1e1ep-1,
      0x1.dae6077p-1, 0x1.d41d41dp-1, 0x1.cd85689p-1, 0x1.c71c71cp-1, 0x1.c0e0704p-1,
      0x1.bacf915p-1, 0x1.b4e81b5p-1, 0x1.af286bdp-1, 0x1.a98ef6p-1,  0x1.a41a41ap-1,
      0x1.9ec8e95p-1, 0x1.999999ap-1, 0x1.948b0fdp-1, 0x1.8f9c19p-1,  0x1.8acb90fp-1,
      0x1.8618618p-1, 0x1.8181818p-1, 0x1.7d05f41p-1, 0x1.78a4c81p-1, 0x1.745d174p-1,
      0x1.702e05cp-1, 0x1.6c16c17p-1, 0x1.6816817p-1, 0x1.642c859p-1, 0x1.605816p-1,
      0x1.5c9882cp-1, 0x1.58ed231p-1, 0x1.5555555p-1, 0x1.51d07ebp-1, 0x1.4e5e0a7p-1,
      0x1.4afd6ap-1,  0x1.47ae148p-1, 0x1.446f865p-1, 0x1.4141414p-1, 0x1.3e22cbdp-1,
      0x1.3b13b14p-1, 0x1.3813814p-1, 0x1.3521cfbp-1, 0x1.323e34ap-1, 0x1.2f684bep-1,
      0x1.2c9fb4ep-1, 0x1.29e412ap-1, 0x1.27350b9p-1, 0x1.2492492p-1, 0x1.21fb781p-1,
      0x1.1f7047ep-1, 0x1.1cf06aep-1, 0x1.1a7b961p-1, 0x1.1811812p-1, 0x1.15b1e5fp-1,
      0x1.135c811p-1, 0x1.1111111p-1, 0x1.0ecf56cp-1, 0x1.0c9715p-1,  0x1.0a6810ap-1,
      0x1.0842108p-1, 0x1.0624dd3p-1, 0x1.041041p-1,  0x1.0204081p-1, 0.5,
  };
  // Logarithms of the reciprocals, with an offset.
  static constexpr double tl[] = {
      -0x1.2p-46,           0x1.b947689310dfap-8, 0x1.b5e909c96d11bp-7, 0x1.45f4f59ed1e08p-6, 0x1.af5f92cbd8bc1p-6,
      0x1.0ba01a606dcdep-5, 0x1.3ed119b9a29cdp-5, 0x1.714834298ed14p-5, 0x1.a30a9d983564cp-5, 0x1.d41d512670665p-5,
      0x1.02428c0f65442p-4, 0x1.1a23444eecb67p-4, 0x1.31b30543f4bddp-4, 0x1.48f3ed39bfc2dp-4, 0x1.5fe8049a0e34bp-4,
      0x1.769140a6a9f3p-4,  0x1.8cf1836c98bdbp-4, 0x1.a30a9d55540cap-4, 0x1.b8de4d1ee8167p-4, 0x1.ce6e4202ca20fp-4,
      0x1.e3bc1accacd3p-4,  0x1.f8c9683b5aafdp-4, 0x1.06cbd68ca9a03p-3, 0x1.11142f19df6c5p-3, 0x1.1b3e71fa7a913p-3,
      0x1.254b4d37a4677p-3, 0x1.2f3b6912cbe9cp-3, 0x1.390f68311581ap-3, 0x1.42c7e7fffc53dp-3, 0x1.4c65808c78cd1p-3,
      0x1.55e8c50751beap-3, 0x1.5f52445dec36cp-3, 0x1.68a288c3f1195p-3, 0x1.71da17bdf0cadp-3, 0x1.7af973608af6ep-3,
      0x1.84011952a250ep-3, 0x1.8cf1837a7e9f4p-3, 0x1.95cb2891e436ap-3, 0x1.9e8e7b0f86974p-3, 0x1.a73beaa5db121p-3,
      0x1.afd3e39455867p-3, 0x1.b856cf060d985p-3, 0x1.c0c5134de1f9p-3,  0x1.c91f1371bc934p-3, 0x1.d1652ffcd3ee8p-3,
      0x1.d997c6f635e09p-3, 0x1.e1b733ab90edp-3,  0x1.e9c3ceadac7ebp-3, 0x1.f1bdeec43a29ap-3, 0x1.f9a5e7a5fa392p-3,
      0x1.00be05ac02ef5p-2, 0x1.04a054d81a29ep-2, 0x1.087a0835957c5p-2, 0x1.0c4b4570994e1p-2, 0x1.101431aa1fe1bp-2,
      0x1.13d4f08b98da2p-2, 0x1.178da53edb85cp-2, 0x1.1b3e71e9f9d22p-2, 0x1.1ee777defdeb7p-2, 0x1.2288d7b48e205p-2,
      0x1.2622b0f52e469p-2, 0x1.29b522a4c62dep-2, 0x1.2d404b0e30f4ap-2, 0x1.30c4478f3fbafp-2, 0x1.34413509f78dfp-2,
  };
  // 10^n by the low bits of the exponent and the top of the mantissa.
  static constexpr float st[] = {0x1.2a05f2p+33f,
                                 0x1.4p+3f,
                                 0x1.9p+6f,
                                 0,
                                 0x1.f4p+9f,
                                 0,
                                 0x1.388p+13f,
                                 0x1.86ap+16f,
                                 0,
                                 0x1.e848p+19f,
                                 0,
                                 0x1.312dp+23f,
                                 0x1.7d784p+26f,
                                 0,
                                 0x1.dcd65p+29f,
                                 0x1p+0f};
  static constexpr double b[] = {0x1.bcb7b15d35067p-2, -0x1.bcbb1cd29cbafp-3, 0x1.2870e2624ce4ep-3};
  static constexpr double c[] = {0x1.bcb7b1526e50ep-2,  -0x1.bcb7b1526e53dp-3, 0x1.287a7636f3fa2p-3,
                                 -0x1.bcb7b146a14b3p-4, 0x1.63c627d5219cbp-4,  -0x1.2880736c8762dp-4,
                                 0x1.fc1ecf913961ap-5};
  // ln(2)/ln(10)
  static constexpr double ln10 = 0x1.34413509f79ffp-2, ln10h = 0x1.34413509f7ap-2, ln10l = -0x1.0cee0ed4ca7e9p-54;
  uint32_t ux = bits(x);
  if (ux >= 0x7f800000u) [[unlikely]] {  // <=-0, nan, inf
    const uint32_t ax = ux << 1;
    if (ax == 0) return -HUGE_VALF;
    if (ux == 0x7f800000u) return x;
    if (ax > 0xff000000u) return x + x;
    return invalid(x);
  }
  if (ux == bits(st[(ux >> 24) & 0xf])) [[unlikely]] {  // x = 10^n
    unsigned je = static_cast<unsigned>((static_cast<int>(ux) >> 23) - 126);
    je = (je * 0x4d104d4) >> 28;
    return static_cast<float>(je);
  }
  if (ux < 0x00800000u) [[unlikely]] {
    if (ux == 0) return -HUGE_VALF;
    const int n = std::countl_zero(ux) - 8;  // subnormal
    ux <<= n;
    ux -= static_cast<uint32_t>(n) << 23;
  }
  const int e = (static_cast<int>(ux) >> 23) - 127;
  const int64_t m = ux & ((1 << 23) - 1), j = (m + (1 << (23 - 7))) >> (23 - 6);
  double tz = toDouble(static_cast<uint64_t>(m) << (52 - 23) | 0x3ffull << 52);
  const double z = tz * tr[j] - 1, z2 = z * z;
  double r = ((e * ln10 + tl[j]) + z * b[0]) + z2 * (b[1] + z * b[2]);
  float ub = static_cast<float>(r);
  const float lb = static_cast<float>(r + 0x1.af23fp-34);
  if (ub != lb) [[unlikely]] {
    double f = z * ((c[0] + z * c[1]) + z2 * ((c[2] + z * c[3]) + z2 * (c[4] + z * c[5] + z2 * c[6])));
    f += ln10l * e;
    f += tl[j] - tl[0];
    const double el = e * ln10h;
    r = el + f;
    ub = static_cast<float>(r);
    tz = r;
    if (!(bits(tz) & ((1 << 28) - 1))) [[unlikely]] {
      const double dr = (el - r) + f;
      r += dr * 32;
      ub = static_cast<float>(r);
    }
  }
  return ub;
}

// Not a port. glibc's f64 cos is LGPL and has no single answer (FMA and non-FMA
// builds differ), so this one is correctly rounded but for ~2^-20 of inputs and
// the reference is matched to within what it disagrees with itself by. A last-bit
// difference from nlsf2a reaches the codec through f32 LPC coefficients, 29 bits
// down. gen_cos_row's are in tables: Task 7 checks those entries against Rust.
// Double-double Taylor after a three-part pi/2 reduction, plain double for the
// terms under 2^-25.
// ponytail: ~50 ns against glibc's ~20; a table-driven kernel if Task 10 shows it.
namespace {

struct DD {
  double hi, lo;
};

DD quickTwoSum(double a, double b) {
  const double s = a + b;
  return {s, b - (s - a)};
}
DD twoSum(double a, double b) {
  const double s = a + b, bb = s - a;
  return {s, (a - (s - bb)) + (b - bb)};
}
DD twoProd(double a, double b) {  // Dekker
  constexpr double kSplit = 0x1p27 + 1;
  const double p = a * b;
  const double ta = kSplit * a, ah = ta - (ta - a), al = a - ah;
  const double tb = kSplit * b, bh = tb - (tb - b), bl = b - bh;
  return {p, ((ah * bh - p) + ah * bl + al * bh) + al * bl};
}
DD add(DD a, DD b) {
  const DD s = twoSum(a.hi, b.hi), t = twoSum(a.lo, b.lo);
  const DD u = quickTwoSum(s.hi, s.lo + t.hi);
  return quickTwoSum(u.hi, u.lo + t.lo);
}
DD mul(DD a, DD b) {
  const DD p = twoProd(a.hi, b.hi);
  return quickTwoSum(p.hi, p.lo + (a.hi * b.lo + a.lo * b.hi));
}

constexpr double kPio2[3] = {0x1.921fb54442d18p+0, 0x1.1a62633145c07p-54, -0x1.f1976b7ed8fbcp-110};
constexpr double kCosTail[] = {0x1.f2cf01972f578p-80,  -0x1.0ce396db7f853p-70, 0x1.e542ba4020225p-62,
                               -0x1.6827863b97d97p-53, 0x1.ae7f3e733b81fp-45,  -0x1.93974a8c07c9dp-37,
                               0x1.1eed8eff8d898p-29,  -0x1.27e4fb7789f5cp-22};
constexpr DD kCosHead[] = {{0x1.a01a01a01a01ap-16, 0x1.a01a01a01a01ap-76},
                           {-0x1.6c16c16c16c17p-10, 0x1.f49f49f49f49fp-65},
                           {0x1.5555555555555p-5, 0x1.5555555555555p-59},
                           {-0x1p-1, 0.0}};
constexpr double kSinTail[] = {0x1.3f3ccdd165fa9p-84,  -0x1.761b41316381ap-75, 0x1.71b8ef6dcf572p-66,
                               -0x1.2f49b46814157p-57, 0x1.952c77030ad4ap-49,  -0x1.ae7f3e733b81fp-41,
                               0x1.6124613a86d09p-33,  -0x1.ae64567f544e4p-26};
constexpr DD kSinHead[] = {{0x1.71de3a556c734p-19, -0x1.c154f8ddc6c00p-73},
                           {-0x1.a01a01a01a01ap-13, -0x1.a01a01a01a01ap-73},
                           {0x1.1111111111111p-7, 0x1.1111111111111p-63},
                           {-0x1.5555555555555p-3, -0x1.5555555555555p-57}};

// Horner: tail(r2) in double, then the double-double coefficients down to 1.
template <size_t NT, size_t ND>
DD kernel(DD r2, const double (&tail)[NT], const DD (&head)[ND]) {
  double t = tail[0];
  for (size_t i = 1; i < NT; ++i) t = tail[i] + r2.hi * t;
  DD y = {t, 0.0};
  for (const DD& c : head) y = add(c, mul(r2, y));
  return add({1.0, 0.0}, mul(r2, y));
}

}  // namespace

double cos(double x) noexcept {
  // Past 2^20 (no call site gets there) the reduction runs out of bits.
  const double ax = std::fabs(x);
  if (!(ax < 0x1p20)) return std::cos(x);
  const double n = std::round(ax * 0x1.45f306dc9c883p-1);
  const DD p1 = twoProd(n, kPio2[0]), p2 = twoProd(n, kPio2[1]);
  DD r = twoSum(ax, -p1.hi);
  r = add(r, {-p1.lo, 0.0});
  r = add(r, {-p2.hi, -p2.lo});
  r = add(r, {-n * kPio2[2], 0.0});

  const DD r2 = mul(r, r);
  const auto q = static_cast<uint64_t>(n) & 3;
  DD y;
  if (q & 1) {
    y = mul(r, kernel(r2, kSinTail, kSinHead));
    if (q == 1) y = {-y.hi, -y.lo};
  } else {
    y = kernel(r2, kCosTail, kCosHead);
    if (q == 2) y = {-y.hi, -y.lo};
  }
  return y.hi;
}

bool fpIsStrict() noexcept {
  // Fused, b*b - c would give the rounding error of c instead of 0. Two loads, so
  // the compiler cannot reuse the first product.
  volatile double v = 1.0 + 0x1p-30;
  const double a = v, b = v;
  v = a * a;
  return b * b - v == 0.0;
}

}  // namespace wa::voip::mlow::m
