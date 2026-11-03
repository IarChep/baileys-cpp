#include "voip/rtcp.h"

#include <algorithm>

#include "crypto/cipher.h"
#include "utils/wrapping.h"

namespace wa::voip {
namespace {

using utils::wrappingAdd;
using utils::wrappingSub;

constexpr size_t kHeaderLen = 8;
constexpr uint64_t kNtpUnixOffset = 2208988800;

template <class Out>
void put32(Out& b, size_t at, uint32_t v) noexcept {
  for (size_t i = 0; i < 4; ++i) b[at + i] = static_cast<uint8_t>(v >> (24 - 8 * i));
}
void append32(Bytes& b, uint32_t v) {
  for (int s = 24; s >= 0; s -= 8) b.push_back(static_cast<uint8_t>(v >> s));
}
uint32_t get32(std::span<const uint8_t> b, size_t at) noexcept {
  return uint32_t{b[at]} << 24 | uint32_t{b[at + 1]} << 16 | uint32_t{b[at + 2]} << 8 | b[at + 3];
}
size_t packetLength(std::span<const uint8_t> b, size_t at) noexcept {
  return (size_t{b[at + 2]} << 8 | b[at + 3]) * 4 + 4;
}

void appendReceptionReport(Bytes& out, const ReceptionReport& r) {
  append32(out, r.ssrc);
  out.push_back(r.fractionLost);
  const auto lost = static_cast<uint32_t>(r.cumulativeLost);
  out.push_back(static_cast<uint8_t>(lost >> 16));
  out.push_back(static_cast<uint8_t>(lost >> 8));
  out.push_back(static_cast<uint8_t>(lost));
  append32(out, r.extendedHighestSequence);
  append32(out, r.jitter);
  append32(out, r.lastSenderReport);
  append32(out, r.delaySinceLastSenderReport);
}

}  // namespace

std::array<uint8_t, 12> buildCompactRtcp208(uint32_t localSsrc, uint32_t remoteSsrc) noexcept {
  std::array<uint8_t, 12> b{0x81, kRtcpCompact, 0, 2};
  put32(b, 4, localSsrc);
  put32(b, 8, remoteSsrc);
  return b;
}

std::array<uint8_t, 8> buildCompactRtcp209(uint32_t localSsrc) noexcept {
  std::array<uint8_t, 8> b{0x81, kRtcpCompact2, 0, 1};
  put32(b, 4, localSsrc);
  return b;
}

std::array<uint8_t, 28> buildSenderReport(uint32_t localSsrc, const SenderStats& stats, uint64_t nowMs) noexcept {
  std::array<uint8_t, 28> b{0x80, kRtcpSr, 0, 6};
  put32(b, 4, localSsrc);
  // NTP seconds since 1900 (truncated to 32 bits, as the reference does) and fraction.
  put32(b, 8, static_cast<uint32_t>(nowMs / 1000 + kNtpUnixOffset));
  put32(b, 12, static_cast<uint32_t>(static_cast<double>(nowMs % 1000) / 1000.0 * 4294967296.0));
  put32(b, 16, stats.rtpTimestamp);
  put32(b, 20, stats.packetsSent);
  put32(b, 24, stats.octetsSent);
  return b;
}

std::array<uint8_t, kCnameLen> buildWhatsappCname(const std::array<uint8_t, 12>& entropy) noexcept {
  constexpr char kHex[] = "0123456789abcdef";
  char random[11];
  for (size_t n = 0; n < 11; ++n) {
    const uint8_t b = entropy[6 + n / 2];
    random[n] = kHex[(n & 1) == 0 ? b >> 4 : b & 0x0f];
  }
  std::array<uint8_t, kCnameLen> c{};
  std::copy_n(random, 5, c.begin());
  std::copy_n("@pj", 3, c.begin() + 5);
  std::copy_n(random + 5, 6, c.begin() + 8);
  std::copy_n(".org", 4, c.begin() + 14);
  return c;
}

Bytes buildSenderReportWithSdes(uint32_t localSsrc, const SenderStats& stats, uint64_t nowMs,
                                const std::array<uint8_t, kCnameLen>& cname, const ReceptionReport* report,
                                bool profileExt) {
  const auto sr = buildSenderReport(localSsrc, stats, nowMs);
  Bytes out(sr.begin(), sr.end());
  out.reserve(28 + 48 + 32);
  if (profileExt) out[0] |= 0x10;
  if (report) {
    out[0] |= 1;
    appendReceptionReport(out, *report);
    out.insert(out.end(), 24, 0);  // native "unavailable" transport / BWE fields
    out[3] = static_cast<uint8_t>(out.size() / 4 - 1);
  }
  const size_t sdes = out.size();
  out.resize(sdes + 32, 0);
  out[sdes] = profileExt ? 0x91 : 0x81;
  out[sdes + 1] = kRtcpSdes;
  out[sdes + 3] = 7;
  put32(out, sdes + 4, localSsrc);
  out[sdes + 8] = 1;  // CNAME
  out[sdes + 9] = kCnameLen;
  std::copy(cname.begin(), cname.end(), out.begin() + static_cast<std::ptrdiff_t>(sdes + 10));
  return out;
}

std::array<uint8_t, 12> buildPli(uint32_t senderSsrc, uint32_t mediaSsrc, bool profileExt) noexcept {
  std::array<uint8_t, 12> b{static_cast<uint8_t>(profileExt ? 0x91 : 0x81), kRtcpPsfb, 0, 2};
  put32(b, 4, senderSsrc);
  put32(b, 8, mediaSsrc);
  return b;
}

std::optional<SenderReportTiming> parseSenderReportTiming(std::span<const uint8_t> c) noexcept {
  for (size_t at = 0; at + 4 <= c.size();) {
    const size_t len = packetLength(c, at);
    if (at + len > c.size()) return std::nullopt;
    if (c[at + 1] == kRtcpSr && len >= 28)
      return SenderReportTiming{get32(c, at + 4), get32(c, at + 8), get32(c, at + 12)};
    at += len;
  }
  return std::nullopt;
}

bool requestsKeyframe(std::span<const uint8_t> c, uint32_t localVideoSsrc) noexcept {
  for (size_t at = 0; at + 4 <= c.size();) {
    if ((c[at] >> 6) != 2) return false;
    const size_t len = packetLength(c, at);
    if (len < 8 || at + len > c.size()) return false;
    if (c[at + 1] == kRtcpPsfb && len >= 12) {
      uint8_t fmt = c[at] & 0x1f;
      if (fmt & 0x10) fmt &= 0x0f;  // WhatsApp's profile bit
      const uint32_t media = get32(c, at + 8);
      if ((fmt == 1 || fmt == 4) && media == localVideoSsrc) return true;
      if (fmt == 4)
        for (size_t fci = at + 12; fci + 8 <= at + len; fci += 8)
          if (get32(c, fci) == localVideoSsrc) return true;
    }
    at += len;
  }
  return false;
}

Bytes protectSrtcp(const SrtpKeys& keys, uint32_t senderSsrc, uint32_t index, std::span<const uint8_t> rtcp) {
  Bytes out(rtcp.begin(), rtcp.end());
  out.reserve(rtcp.size() + kSrtcpTrailerLen);
  if (out.size() > kHeaderLen)
    cryptPayload(keys, senderSsrc, static_cast<uint16_t>(index), index >> 16, std::span(out).subspan(kHeaderLen));
  append32(out, 0x80000000u | index);
  const Bytes mac = crypto::hmacSha1(keys.authKey, {out});
  out.insert(out.end(), mac.begin(), mac.begin() + kSrtcpTagLen);
  return out;
}

std::optional<std::pair<Bytes, uint32_t>> unprotectSrtcp(const SrtpKeys& keys, uint32_t senderSsrc,
                                                         std::span<const uint8_t> packet) {
  if (packet.size() < kHeaderLen + kSrtcpTrailerLen) return std::nullopt;
  const size_t tagAt = packet.size() - kSrtcpTagLen;
  const Bytes mac = crypto::hmacSha1(keys.authKey, {packet.first(tagAt)});
  uint8_t diff = 0;  // constant time
  for (size_t i = 0; i < kSrtcpTagLen; ++i) diff |= static_cast<uint8_t>(mac[i] ^ packet[tagAt + i]);
  if (diff != 0) return std::nullopt;
  const size_t indexAt = tagAt - 4;
  const uint32_t index = get32(packet, indexAt) & 0x7fffffffu;
  Bytes out(packet.begin(), packet.begin() + static_cast<std::ptrdiff_t>(indexAt));
  cryptPayload(keys, senderSsrc, static_cast<uint16_t>(index), index >> 16, std::span(out).subspan(kHeaderLen));
  return std::pair{std::move(out), index};
}

void ReceptionStats::observe(uint32_t ssrc, uint16_t seq, uint32_t rtpTimestamp, uint64_t arrivalMs,
                             uint32_t clockRate) {
  std::lock_guard lk(mtx_);
  State& s = s_;
  if (!s.hasSsrc || s.ssrc != ssrc) {  // a new stream
    s = State{};
    s.hasSsrc = true;
    s.ssrc = ssrc;
    s.baseSeq = s.maxSeq = seq;
    s.received = 1;
  } else {
    const uint16_t delta = wrappingSub(seq, s.maxSeq);
    if (delta != 0 && delta < 0x8000) {
      if (seq < s.maxSeq) s.cycles = wrappingAdd(s.cycles, 0x10000u);
      s.maxSeq = seq;
    }
    s.received = wrappingAdd(s.received, 1u);
  }
  // Transit time in RTP units (both sides wrap; only differences matter).
  const auto arrivalRtp = static_cast<uint32_t>(arrivalMs * clockRate / 1000);
  const uint32_t transit = wrappingSub(arrivalRtp, rtpTimestamp);
  if (s.hasTransit) {
    const auto d = static_cast<int32_t>(wrappingSub(transit, s.transit));
    const uint64_t distance = d < 0 ? static_cast<uint64_t>(-int64_t{d}) : static_cast<uint64_t>(d);
    const uint64_t decay = (s.jitterQ4 + 8) >> 4;
    s.jitterQ4 += distance;
    s.jitterQ4 = s.jitterQ4 >= decay ? s.jitterQ4 - decay : 0;
  }
  s.transit = transit;
  s.hasTransit = true;
}

void ReceptionStats::observeSenderReport(uint32_t senderSsrc, uint32_t ntpSeconds, uint32_t ntpFraction,
                                         uint64_t arrivalMs) {
  std::lock_guard lk(mtx_);
  if (!s_.hasSsrc || s_.ssrc != senderSsrc) return;
  s_.lastSr = (ntpSeconds << 16) | (ntpFraction >> 16);  // middle 32 bits of the NTP stamp
  s_.lastSrAtMs = arrivalMs;
  s_.hasSenderReport = true;
}

std::optional<ReceptionReport> ReceptionStats::report(uint64_t nowMs) {
  std::lock_guard lk(mtx_);
  State& s = s_;
  if (!s.hasSsrc) return std::nullopt;
  const uint32_t expected =
      wrappingAdd(wrappingSub(wrappingAdd(s.cycles, uint32_t{s.maxSeq}), uint32_t{s.baseSeq}), 1u);
  const uint32_t expectedInterval = wrappingSub(expected, s.expectedPrior);
  const uint32_t receivedInterval = wrappingSub(s.received, s.receivedPrior);
  const int64_t lostInterval = int64_t{expectedInterval} - int64_t{receivedInterval};
  ReceptionReport r;
  if (expectedInterval != 0 && lostInterval > 0)
    r.fractionLost = static_cast<uint8_t>(std::min<int64_t>(lostInterval * 256 / expectedInterval, 255));
  s.expectedPrior = expected;
  s.receivedPrior = s.received;
  r.ssrc = s.ssrc;
  r.cumulativeLost =
      static_cast<int32_t>(std::clamp<int64_t>(int64_t{expected} - int64_t{s.received}, -0x800000, 0x7fffff));
  r.extendedHighestSequence = s.cycles | s.maxSeq;
  r.jitter = static_cast<uint32_t>(std::min<uint64_t>(s.jitterQ4 >> 4, UINT32_MAX));
  r.lastSenderReport = s.lastSr;
  if (s.hasSenderReport) {
    const uint64_t elapsed = nowMs > s.lastSrAtMs ? nowMs - s.lastSrAtMs : 0;
    r.delaySinceLastSenderReport = static_cast<uint32_t>(std::min<uint64_t>(elapsed * 65536 / 1000, UINT32_MAX));
  }
  return r;
}

}  // namespace wa::voip
