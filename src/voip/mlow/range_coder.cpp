// Port of whatsapp-rust wacore/src/voip/mlow/rangecoder.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
#include "voip/mlow/range_coder.h"

#include <algorithm>
#include <bit>

#include "utils/wrapping.h"

namespace wa::voip::mlow {
namespace {

using utils::wrappingAdd;
using utils::wrappingMul;
using utils::wrappingSub;

constexpr uint32_t kSymBits = 8, kCodeBits = 32, kSymMax = 255;
constexpr uint32_t kCodeTop = 1u << 31, kCodeBot = kCodeTop >> kSymBits;
constexpr uint32_t kCodeExtra = (kCodeBits - 2) % kSymBits + 1;  // 7
constexpr uint32_t kWindowSize = 32, kCodeShift = kCodeBits - kSymBits - 1;
constexpr int kUintBits = 8;
constexpr int kSymBitsInt = 8;  // for the signed bit counters

int ilog(uint32_t x) { return static_cast<int>(kCodeBits) - std::countl_zero(x); }

// Rust's u32 `x << n` with n < 32 drops the high bits; so does this, on purpose.
uint32_t shl(uint32_t x, uint32_t n) { return static_cast<uint32_t>(static_cast<uint64_t>(x) << n); }

}  // namespace

RangeDecoder::RangeDecoder(std::span<const uint8_t> buf) noexcept
    : buf_(buf),
      storage_(static_cast<uint32_t>(buf.size())),
      nbitsTotal_(static_cast<int>(kCodeBits) + 1 - static_cast<int>(((kCodeBits - kCodeExtra) / kSymBits) * kSymBits)),
      rng_(1u << kCodeExtra) {
  rem_ = static_cast<int>(readByte());
  val_ = rng_ - 1 - static_cast<uint32_t>(rem_ >> (kSymBits - kCodeExtra));
  normalize();
}

uint32_t RangeDecoder::readByte() noexcept { return offs_ < storage_ ? buf_[offs_++] : 0; }

uint32_t RangeDecoder::readByteFromEnd() noexcept {
  if (endOffs_ >= storage_) return 0;
  ++endOffs_;
  return buf_[storage_ - endOffs_];
}

void RangeDecoder::normalize() noexcept {
  // rng 0 (only from a CDF that is not monotone) would loop forever, in Rust too.
  if (rng_ == 0) [[unlikely]] {
    err_ = 1;
    rng_ = 1;
  }
  while (rng_ <= kCodeBot) {
    nbitsTotal_ += kSymBitsInt;
    rng_ <<= kSymBits;
    const int sym0 = rem_;
    rem_ = static_cast<int>(readByte());
    const int sym = (sym0 << kSymBits | rem_) >> (kSymBits - kCodeExtra);
    val_ = wrappingAdd(shl(val_, kSymBits), kSymMax & ~static_cast<uint32_t>(sym)) & (kCodeTop - 1);
  }
}

uint32_t RangeDecoder::decode(uint32_t ft) noexcept {
  if (ft == 0 || (ext_ = rng_ / ft) == 0) {
    err_ = 1;
    ext_ = 1;
    return 0;
  }
  const uint32_t s = val_ / ext_;
  return ft - std::min(s + 1, ft);
}

uint32_t RangeDecoder::decodeBin(uint32_t bits) noexcept {
  ext_ = rng_ >> bits;
  if (ext_ == 0) {
    err_ = 1;
    ext_ = 1;
    return 0;
  }
  const uint32_t s = val_ / ext_, ft = 1u << bits;
  return ft - std::min(s + 1, ft);
}

uint32_t RangeDecoder::decodeRawSymbol(uint32_t nbits) noexcept {
  const uint32_t sym = decodeBin(nbits);
  update(sym, sym + 1, 1u << nbits);
  return sym;
}

void RangeDecoder::update(uint32_t fl, uint32_t fh, uint32_t ft) noexcept {
  const uint32_t s = wrappingMul(ext_, wrappingSub(ft, fh));
  val_ = wrappingSub(val_, s);
  rng_ = fl > 0 ? wrappingMul(ext_, wrappingSub(fh, fl)) : wrappingSub(rng_, s);
  normalize();
}

int RangeDecoder::bitLogp(uint32_t logp) noexcept {
  const uint32_t r = rng_, dv = val_, s = r >> logp;
  const int ret = dv < s ? 1 : 0;
  if (ret == 0) {
    val_ = dv - s;
    rng_ = r - s;
  } else {
    rng_ = s;
  }
  normalize();
  return ret;
}

int RangeDecoder::decodeIcdf(std::span<const uint8_t> icdf, uint32_t ftb) noexcept {
  if (icdf.empty()) {
    err_ = 1;
    return 0;
  }
  const uint32_t dv = val_, r = rng_ >> ftb;
  int ret = -1;
  uint32_t t = 0, s = rng_;
  do {
    t = s;
    ++ret;
    s = wrappingMul(r, static_cast<uint32_t>(icdf[static_cast<size_t>(ret)]));
  } while (dv < s && static_cast<size_t>(ret) < icdf.size() - 1);
  val_ = dv - s;
  rng_ = t - s;
  normalize();
  return ret;
}

namespace {

// The shared body of the decodeCdf variants; at(i) reads entry i of an n-entry CDF.
template <class At>
int decodeCdfWith(RangeDecoder& d, int& err, size_t n, At at) {
  if (n < 2) {
    err = 1;
    return 0;
  }
  const uint32_t base = at(0);
  if (at(n - 1) <= base) {
    err = 1;
    return 0;
  }
  const uint32_t ft = at(n - 1) - base;
  const uint32_t target = base + d.decode(ft);
  size_t k = 0;
  while (k < n - 1 && at(k + 1) <= target) ++k;
  // A CDF that is not monotone wraps here as in the Rust release build (tables never are).
  d.update(wrappingSub(at(k), base), wrappingSub(at(k + 1), base), ft);
  return static_cast<int>(k);
}

}  // namespace

int RangeDecoder::decodeCdf(std::span<const uint16_t> cdf) noexcept {
  return decodeCdfWith(*this, err_, cdf.size(), [&](size_t i) -> uint32_t { return cdf[i]; });
}

int RangeDecoder::decodeCdfWindow(std::span<const uint16_t> base, size_t start, size_t n) noexcept {
  return decodeCdfWith(*this, err_, n,
                       [&](size_t i) -> uint32_t { return start + i < base.size() ? base[start + i] : 0; });
}

int RangeDecoder::decodeCdfLe16(std::span<const uint8_t> bytes) noexcept {
  return decodeCdfWith(*this, err_, bytes.size() / 2, [&](size_t i) -> uint32_t {
    return static_cast<uint32_t>(bytes[2 * i] | bytes[2 * i + 1] << 8);
  });
}

uint32_t RangeDecoder::bits(uint32_t n) noexcept {
  uint32_t window = endWindow_;
  int available = nendBits_;
  if (static_cast<uint32_t>(available) < n) {
    do {
      window |= shl(readByteFromEnd(), static_cast<uint32_t>(available));
      available += kSymBitsInt;
    } while (static_cast<uint32_t>(available) <= kWindowSize - kSymBits);
  }
  const uint32_t ret = window & ((1u << n) - 1);
  window >>= n;
  available -= static_cast<int>(n);
  endWindow_ = window;
  nendBits_ = available;
  nbitsTotal_ += static_cast<int>(n);
  return ret;
}

uint32_t RangeDecoder::decodeUint(uint32_t ft0) noexcept {
  uint32_t ft = ft0 - 1;
  int ftb = ilog(ft);
  if (ftb > kUintBits) {
    ftb -= kUintBits;
    const uint32_t t = (ft >> ftb) + 1;
    const uint32_t s = decode(t);
    update(s, s + 1, t);
    const uint32_t v = s << ftb | bits(static_cast<uint32_t>(ftb));
    if (v <= ft) return v;
    err_ = 1;
    return ft;
  }
  ft += 1;
  const uint32_t s = decode(ft);
  update(s, s + 1, ft);
  return s;
}

int RangeDecoder::decode64FineSym() noexcept {
  ext_ = rng_ >> 6;
  if (ext_ == 0) {
    err_ = 1;
    ext_ = 1;
    return 0;
  }
  const uint32_t s = val_ / ext_;
  const int sym = static_cast<int>(std::clamp<int64_t>(63 - static_cast<int64_t>(s), 0, 64));
  update(static_cast<uint32_t>(sym), static_cast<uint32_t>(sym) + 1, 64);
  return sym;
}

int RangeDecoder::tell() const noexcept { return nbitsTotal_ - ilog(rng_); }

void RangeEncoder::reset() noexcept {
  endOffs_ = endWindow_ = 0;
  nendBits_ = 0;
  nbitsTotal_ = kCodeBits + 1;
  offs_ = 0;
  rng_ = kCodeTop;
  val_ = ext_ = 0;
  rem_ = -1;
  err_ = 0;
}

void RangeEncoder::writeByte(uint32_t b) noexcept {
  if (offs_ + endOffs_ < storage_) buf_[offs_++] = static_cast<uint8_t>(b);
  else err_ = -1;
}

void RangeEncoder::writeByteAtEnd(uint32_t b) noexcept {
  if (offs_ + endOffs_ < storage_) buf_[storage_ - ++endOffs_] = static_cast<uint8_t>(b);
  else err_ = -1;
}

void RangeEncoder::carryOut(int c) noexcept {
  if (static_cast<uint32_t>(c) == kSymMax) {
    ++ext_;
    return;
  }
  const int carry = c >> kSymBits;
  if (rem_ >= 0) writeByte(static_cast<uint32_t>(rem_ + carry));
  if (ext_ > 0) {
    const auto sym = static_cast<uint32_t>((static_cast<int>(kSymMax) + carry) & static_cast<int>(kSymMax));
    do writeByte(sym);
    while (--ext_ != 0);
  }
  rem_ = c & static_cast<int>(kSymMax);
}

void RangeEncoder::normalize() noexcept {
  if (rng_ == 0) [[unlikely]] {  // as in RangeDecoder::normalize
    err_ = -1;
    rng_ = 1;
  }
  while (rng_ <= kCodeBot) {
    carryOut(static_cast<int>(val_ >> kCodeShift));
    val_ = shl(val_, kSymBits) & (kCodeTop - 1);
    rng_ <<= kSymBits;
    nbitsTotal_ += kSymBitsInt;
  }
}

void RangeEncoder::encode(uint32_t fl, uint32_t fh, uint32_t ft) noexcept {
  if (ft == 0) {
    err_ = -1;
    return;
  }
  const uint32_t r = rng_ / ft;
  if (fl > 0) {
    val_ = wrappingAdd(val_, wrappingSub(rng_, wrappingMul(r, ft - fl)));
    rng_ = wrappingMul(r, fh - fl);
  } else {
    rng_ = wrappingSub(rng_, wrappingMul(r, ft - fh));
  }
  normalize();
}

void RangeEncoder::bitLogp(int val, uint32_t logp) noexcept {
  const uint32_t r = rng_, l = val_, s = r >> logp, r2 = r - s;
  if (val != 0) {
    val_ = wrappingAdd(l, r2);
    rng_ = s;
  } else {
    rng_ = r2;
  }
  normalize();
}

void RangeEncoder::encodeIcdf(int s, std::span<const uint8_t> icdf, uint32_t ftb) noexcept {
  const uint32_t r = rng_ >> ftb;
  const auto at = [&](int i) -> uint32_t { return icdf[static_cast<size_t>(i)]; };
  if (s > 0) {
    val_ = wrappingAdd(val_, wrappingSub(rng_, wrappingMul(r, at(s - 1))));
    rng_ = wrappingMul(
        r, static_cast<uint32_t>(utils::wrappingSub(icdf[static_cast<size_t>(s - 1)], icdf[static_cast<size_t>(s)])));
  } else {
    rng_ = wrappingSub(rng_, wrappingMul(r, at(s)));
  }
  normalize();
}

void RangeEncoder::encodeCdf(int s, std::span<const uint16_t> cdf) noexcept { encodeCdfWindow(s, cdf, 0, cdf.size()); }

void RangeEncoder::encodeCdfWindow(int s, std::span<const uint16_t> base, size_t start, size_t n) noexcept {
  if (n < 2 || s < 0 || static_cast<size_t>(s) + 1 >= n) {
    err_ = -1;
    return;
  }
  const auto at = [&](size_t i) -> uint32_t { return start + i < base.size() ? base[start + i] : 0; };
  const uint32_t cbase = at(0), last = at(n - 1);
  if (last <= cbase) {
    err_ = -1;
    return;
  }
  const auto k = static_cast<size_t>(s);
  encode(at(k) - cbase, at(k + 1) - cbase, last - cbase);
}

void RangeEncoder::bits(uint32_t fl, uint32_t n) noexcept {
  uint32_t window = endWindow_;
  int used = nendBits_;
  if (used + static_cast<int>(n) > static_cast<int>(kWindowSize)) {
    do {
      writeByteAtEnd(window & kSymMax);
      window >>= kSymBits;
      used -= kSymBitsInt;
    } while (used >= kSymBitsInt);
  }
  window |= shl(fl, static_cast<uint32_t>(used) & 31);  // Rust wrapping_shl masks the count
  used += static_cast<int>(n);
  endWindow_ = window;
  nendBits_ = used;
  nbitsTotal_ += static_cast<int>(n);
}

void RangeEncoder::encodeUint(uint32_t fl, uint32_t ft0) noexcept {
  const uint32_t ft = ft0 - 1;
  const int ftb = ilog(ft);
  if (ftb > kUintBits) {
    const auto shift = static_cast<uint32_t>(ftb - kUintBits);
    const uint32_t t = (ft >> shift) + 1;
    encode(fl >> shift, (fl >> shift) + 1, t);
    bits(fl & ((1u << shift) - 1), shift);
  } else {
    encode(fl, fl + 1, ft + 1);
  }
}

void RangeEncoder::done() noexcept {
  int l = static_cast<int>(kCodeBits) - ilog(rng_);
  uint32_t msk = (kCodeTop - 1) >> l;
  uint32_t end = wrappingAdd(val_, msk) & ~msk;
  if ((end | msk) >= wrappingAdd(val_, rng_)) {
    ++l;
    msk >>= 1;
    end = wrappingAdd(val_, msk) & ~msk;
  }
  while (l > 0) {
    carryOut(static_cast<int>(end >> kCodeShift));
    end = shl(end, kSymBits) & (kCodeTop - 1);
    l -= kSymBitsInt;
  }
  if (rem_ >= 0 || ext_ > 0) carryOut(0);
  uint32_t window = endWindow_;
  int used = nendBits_;
  while (used >= kSymBitsInt) {
    writeByteAtEnd(window & kSymMax);
    window >>= kSymBits;
    used -= kSymBitsInt;
  }
  if (err_ != 0) return;
  std::fill(buf_.begin() + offs_, buf_.begin() + (storage_ - endOffs_), uint8_t{0});
  if (used > 0) {
    if (endOffs_ >= storage_ - offs_) err_ = -1;
    else buf_[storage_ - endOffs_ - 1] |= static_cast<uint8_t>(window);
  }
}

}  // namespace wa::voip::mlow
