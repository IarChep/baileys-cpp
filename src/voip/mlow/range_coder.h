#pragma once
// Port of whatsapp-rust wacore/src/voip/mlow/rangecoder.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
// The Opus/CELT range coder (RFC 6716 §4.1, ec_dec / ec_enc) MLow reuses
// verbatim: range-coded symbols from the front of the buffer, raw bits from the back.
#include <array>
#include <cstdint>
#include <span>

namespace wa::voip::mlow {

class RangeDecoder {
 public:
  explicit RangeDecoder(std::span<const uint8_t> buf) noexcept;

  // Cumulative frequency in [0, ft) of the next symbol; then update().
  uint32_t decode(uint32_t ft) noexcept;
  void update(uint32_t fl, uint32_t fh, uint32_t ft) noexcept;
  uint32_t decodeRawSymbol(uint32_t nbits) noexcept;  // uniform nbits-bit symbol off the range stream
  int bitLogp(uint32_t logp) noexcept;                // P(1) = 1/2^logp
  int decodeIcdf(std::span<const uint8_t> icdf, uint32_t ftb) noexcept;
  // Against a cumulative u16 CDF; the total is cdf[n-1] - cdf[0].
  int decodeCdf(std::span<const uint16_t> cdf) noexcept;
  // decodeCdf on base[start, start+n), positions past the end reading 0.
  int decodeCdfWindow(std::span<const uint16_t> base, size_t start, size_t n) noexcept;
  // decodeCdf on n little-endian u16s.
  int decodeCdfLe16(std::span<const uint8_t> bytes) noexcept;
  uint32_t bits(uint32_t n) noexcept;  // raw bits from the back, LSB first
  uint32_t decodeUint(uint32_t ft) noexcept;
  int decode64FineSym() noexcept;
  [[nodiscard]] int tell() const noexcept;  // bits consumed, rounded up
  [[nodiscard]] uint32_t storage() const noexcept { return storage_; }
  [[nodiscard]] int err() const noexcept { return err_; }
  // The ec_dec words after the buffer pointer, as the WASM snapshots them.
  [[nodiscard]] std::array<uint32_t, 11> oracleState() const noexcept {
    return {storage_, endOffs_, endWindow_, static_cast<uint32_t>(nendBits_), static_cast<uint32_t>(nbitsTotal_), offs_,
            rng_,     val_,     ext_,       static_cast<uint32_t>(rem_),      static_cast<uint32_t>(err_)};
  }

 private:
  uint32_t readByte() noexcept;
  uint32_t readByteFromEnd() noexcept;
  void normalize() noexcept;
  uint32_t decodeBin(uint32_t bits) noexcept;

  std::span<const uint8_t> buf_;
  uint32_t storage_, endOffs_ = 0, endWindow_ = 0;
  int nendBits_ = 0, nbitsTotal_;
  uint32_t offs_ = 0, rng_, val_ = 0, ext_ = 0;
  int rem_ = 0, err_ = 0;
};

class RangeEncoder {
 public:
  // Writes into `buf`; storage is its whole size.
  explicit RangeEncoder(std::span<uint8_t> buf) noexcept : buf_(buf), storage_(static_cast<uint32_t>(buf.size())) {}
  void reset() noexcept;
  [[nodiscard]] int err() const noexcept { return err_; }

  void encode(uint32_t fl, uint32_t fh, uint32_t ft) noexcept;
  void bitLogp(int val, uint32_t logp) noexcept;
  void encodeIcdf(int s, std::span<const uint8_t> icdf, uint32_t ftb) noexcept;
  void encodeCdf(int s, std::span<const uint16_t> cdf) noexcept;
  void encodeCdfWindow(int s, std::span<const uint16_t> base, size_t start, size_t n) noexcept;
  void bits(uint32_t fl, uint32_t n) noexcept;
  void encodeUint(uint32_t fl, uint32_t ft) noexcept;
  void encodeRawSymbol(uint32_t sym, uint32_t nbits) noexcept { encode(sym, sym + 1, 1u << nbits); }
  void encode64FineSym(int sym) noexcept { encode(static_cast<uint32_t>(sym), static_cast<uint32_t>(sym) + 1, 64); }
  // Flushes and merges the raw bits: afterwards the buffer is the payload.
  void done() noexcept;
  // Front bytes + back bytes (the gap is done()'s zero fill).
  [[nodiscard]] size_t consumedLen() const noexcept { return offs_ + endOffs_; }

 private:
  void writeByte(uint32_t b) noexcept;
  void writeByteAtEnd(uint32_t b) noexcept;
  void carryOut(int c) noexcept;
  void normalize() noexcept;

  std::span<uint8_t> buf_;
  uint32_t storage_, endOffs_ = 0, endWindow_ = 0;
  int nendBits_ = 0, nbitsTotal_ = 33;
  uint32_t offs_ = 0, rng_ = 1u << 31, val_ = 0, ext_ = 0;
  int rem_ = -1, err_ = 0;
};

}  // namespace wa::voip::mlow
