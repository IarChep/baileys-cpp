#include "voip/rtp.h"

#include <algorithm>

#include "utils/wrapping.h"

namespace wa::voip {
namespace {

void putU16(Bytes& b, uint16_t v) {
  b.push_back(static_cast<uint8_t>(v >> 8));
  b.push_back(static_cast<uint8_t>(v));
}
void putU32(Bytes& b, uint32_t v) {
  for (int s = 24; s >= 0; s -= 8) b.push_back(static_cast<uint8_t>(v >> s));
}
uint16_t getU16(std::span<const uint8_t> b, size_t at) {
  return static_cast<uint16_t>(static_cast<unsigned>(b[at]) << 8 | b[at + 1]);
}
uint32_t getU32(std::span<const uint8_t> b, size_t at) {
  return uint32_t{b[at]} << 24 | uint32_t{b[at + 1]} << 16 | uint32_t{b[at + 2]} << 8 | b[at + 3];
}

// The 16-bit distance a - b in (-32768, 32768].
int seqDelta(uint16_t a, uint16_t b) { return int{a} - int{b}; }

}  // namespace

Bytes encodeRtpHeader(const RtpHeader& h) {
  Bytes out;
  out.reserve(16 + h.extData.size());
  out.push_back(static_cast<uint8_t>(0x80 | (h.extProfile ? 0x10 : 0)));
  out.push_back(static_cast<uint8_t>((h.marker ? 0x80 : 0) | (h.payloadType & 0x7f)));
  putU16(out, h.seq);
  putU32(out, h.timestamp);
  putU32(out, h.ssrc);
  if (h.extProfile) {
    putU16(out, *h.extProfile);
    putU16(out, static_cast<uint16_t>(h.extData.size() / 4));
    out.insert(out.end(), h.extData.begin(), h.extData.end());
  }
  return out;
}

std::optional<size_t> rtpHeaderLength(std::span<const uint8_t> p) noexcept {
  if (p.size() < 12 || (p[0] >> 6) != 2) return std::nullopt;
  size_t len = 12 + size_t{p[0] & 0x0fu} * 4;
  if (p.size() < len) return std::nullopt;
  if (p[0] & 0x10) {
    if (p.size() < len + 4) return std::nullopt;
    len += 4 + size_t{getU16(p, len + 2)} * 4;
    if (p.size() < len) return std::nullopt;
  }
  return len;
}

std::optional<RtpHeader> parseRtpHeader(std::span<const uint8_t> p) {
  if (!rtpHeaderLength(p)) return std::nullopt;
  RtpHeader h;
  h.marker = (p[1] & 0x80) != 0;
  h.payloadType = p[1] & 0x7f;
  h.seq = getU16(p, 2);
  h.timestamp = getU32(p, 4);
  h.ssrc = getU32(p, 8);
  if (p[0] & 0x10) {
    const size_t ext = 12 + size_t{p[0] & 0x0fu} * 4;
    h.extProfile = getU16(p, ext);
    const size_t words = getU16(p, ext + 2);
    h.extData.assign(p.begin() + static_cast<std::ptrdiff_t>(ext + 4),
                     p.begin() + static_cast<std::ptrdiff_t>(ext + 4 + words * 4));
  }
  return h;
}

bool isDtxPayload(std::span<const uint8_t> p) noexcept {
  if (p.empty() || p.size() > 15) return false;
  const uint8_t b0 = p[0];
  if (p.size() == 1) return b0 == 0x10 || b0 == 0x88 || b0 == 0x90;
  if ((b0 & 0xf8) == 0x08 || b0 == 0x0a) return true;
  return (b0 & 0xf0) == 0x30 && p.size() <= 6;
}

RtpHeader RtpStream::next(std::span<const uint8_t> payload, bool marker) {
  // Priming frames (meowcaller's Opus warm-up) are not sent by this port, so
  // every non-DTX payload counts as speech.
  const bool dtx = isDtxPayload(payload);
  RtpHeader h;
  h.marker = marker || (!dtx && !speechStarted_);
  if (!dtx) speechStarted_ = true;
  h.payloadType = kPayloadTypeAudio;
  h.seq = seq_;
  h.timestamp = timestamp_;
  h.ssrc = ssrc_;
  h.extProfile = kWhatsappExtProfile;
  if (dtx) h.extData = {0x30, 0x01, 0x00, 0x00};
  seq_ = utils::wrappingAdd(seq_, uint16_t{1});
  timestamp_ = utils::wrappingAdd(timestamp_, samplesPerPacket_);
  return h;
}

uint32_t SendRoc::advance(uint16_t seq) noexcept {
  if (!init_) {
    init_ = true;
  } else if (seqDelta(seq, last_) < -32768) {
    roc_ = utils::wrappingAdd(roc_, 1u);
  }
  last_ = seq;
  return roc_;
}

uint32_t RecvRoc::estimate(uint16_t seq) const noexcept {
  if (!init_) return roc_;
  if (highest_ < 0x8000) return seqDelta(seq, highest_) > 0x8000 ? utils::wrappingSub(roc_, 1u) : roc_;
  return seqDelta(highest_, seq) > 0x8000 ? utils::wrappingAdd(roc_, 1u) : roc_;
}

void RecvRoc::commit(uint32_t roc, uint16_t seq) noexcept {
  if (!init_) {
    highest_ = seq;
    init_ = true;
    return;
  }
  if (roc == roc_) {
    highest_ = std::max(highest_, seq);
  } else if (roc == utils::wrappingAdd(roc_, 1u)) {
    roc_ = roc;
    highest_ = seq;
  }
}

bool ReplayWindow::accepts(uint64_t index) const noexcept {
  if (!init_ || index > highest_) return true;
  const uint64_t behind = highest_ - index;
  return behind < kSize && (seen_ >> behind & 1) == 0;
}

void ReplayWindow::mark(uint64_t index) noexcept {
  if (!init_) {
    init_ = true;
    highest_ = index;
    seen_ = 1;
  } else if (index > highest_) {
    const uint64_t ahead = index - highest_;
    seen_ = ahead >= kSize ? 1 : (seen_ << ahead) | 1;
    highest_ = index;
  } else if (const uint64_t behind = highest_ - index; behind < kSize) {
    seen_ |= uint64_t{1} << behind;
  }
}

MediaPipeline::MediaPipeline(std::span<const uint8_t> callKey, std::string_view selfJid, std::string_view peerJid,
                             uint32_t ssrc, uint32_t samplesPerPacket)
    : sendKeys_(deriveE2eSrtpKeys(callKey, participantId(selfJid))),
      stream_(ssrc, samplesPerPacket),
      recvKeys_(deriveE2eSrtpKeys(callKey, participantId(peerJid))) {}

Bytes MediaPipeline::protectAudio(std::span<const uint8_t> payload) {
  std::lock_guard lk(sendMtx_);
  return protectLocked(stream_.next(payload, false), payload);
}

Bytes encodeVideoExtension(const VideoRtpExtension& e) {
  const auto bw = e.initialBandwidth, off = static_cast<uint16_t>(e.shortOffset), ts = e.transportSequence;
  return {0x30,
          e.mediaFrameInfo,
          0x51,
          static_cast<uint8_t>(bw >> 8),
          static_cast<uint8_t>(bw),
          0x61,
          static_cast<uint8_t>(off >> 8),
          static_cast<uint8_t>(off),
          0x91,
          static_cast<uint8_t>(ts >> 8),
          static_cast<uint8_t>(ts),
          0};
}

std::optional<VideoRtpExtension> parseVideoExtension(const RtpHeader& h) {
  const Bytes& x = h.extData;
  if (h.extProfile != kWhatsappExtProfile || x.size() != 12 || x[0] != 0x30 || x[2] != 0x51 || x[5] != 0x61 ||
      x[8] != 0x91 || x[11] != 0)
    return std::nullopt;
  return VideoRtpExtension{x[1], static_cast<uint16_t>(x[3] << 8 | x[4]),
                           static_cast<int16_t>(static_cast<uint16_t>(x[6] << 8 | x[7])),
                           static_cast<uint16_t>(x[9] << 8 | x[10])};
}

uint32_t videoStrideTicks(std::chrono::microseconds d) noexcept {
  if (d.count() <= 0) return kVideoClockRate / 15;
  const auto ticks = (d.count() * kVideoClockRate + 500'000) / 1'000'000;
  return ticks <= 0 ? kVideoClockRate / 15 : static_cast<uint32_t>(std::min<int64_t>(ticks, kVideoClockRate * 10));
}

RtpHeader VideoRtpStream::next(bool lastInAu, uint8_t mediaFrameInfo, uint32_t strideTicks) {
  RtpHeader h{.marker = lastInAu,
              .payloadType = kPayloadTypeH264,
              .seq = seq_,
              .timestamp = timestamp_,
              .ssrc = ssrc_,
              .extProfile = kWhatsappExtProfile,
              .extData = encodeVideoExtension({.mediaFrameInfo = mediaFrameInfo, .transportSequence = transportSeq_})};
  seq_ = utils::wrappingAdd(seq_, uint16_t{1});
  transportSeq_ = utils::wrappingAdd(transportSeq_, uint16_t{1});
  if (lastInAu) timestamp_ = utils::wrappingAdd(timestamp_, strideTicks);
  return h;
}

Bytes MediaPipeline::protectRtp(const RtpHeader& header, std::span<const uint8_t> payload) {
  std::lock_guard lk(sendMtx_);
  return protectLocked(header, payload);
}

Bytes MediaPipeline::protectLocked(const RtpHeader& header, std::span<const uint8_t> payload) {
  const uint32_t roc = sendRoc_.advance(header.seq);
  Bytes packet = encodeRtpHeader(header);
  const size_t headerLen = packet.size();
  packet.insert(packet.end(), payload.begin(), payload.end());
  cryptPayload(sendKeys_, header.ssrc, header.seq, roc, std::span(packet).subspan(headerLen));
  const auto tag = warpTag(sendKeys_.authKey, packet, roc);
  packet.insert(packet.end(), tag.begin(), tag.end());
  packetsSent_.fetch_add(1, std::memory_order_relaxed);
  octetsSent_.fetch_add(static_cast<uint32_t>(payload.size()), std::memory_order_relaxed);
  rtpTimestamp_.store(header.timestamp, std::memory_order_relaxed);
  return packet;
}

std::optional<std::pair<RtpHeader, Bytes>> MediaPipeline::unprotect(std::span<const uint8_t> packet) {
  if (packet.size() < 12 + kWarpTagLen) return std::nullopt;
  const auto body = packet.first(packet.size() - kWarpTagLen);
  const auto tag = packet.last(kWarpTagLen);
  const auto headerLen = rtpHeaderLength(body);
  if (!headerLen || body.size() <= *headerLen) return std::nullopt;
  auto header = parseRtpHeader(body);
  if (!header) return std::nullopt;
  std::lock_guard lk(recvMtx_);
  const uint32_t roc = recvRoc_.estimate(header->seq);
  const uint64_t index = uint64_t{roc} << 16 | header->seq;
  if (!replay_.accepts(index)) return std::nullopt;
  const auto expected = warpTag(recvKeys_.authKey, body, roc);
  uint8_t diff = 0;  // constant time
  for (size_t i = 0; i < kWarpTagLen; ++i) diff |= static_cast<uint8_t>(expected[i] ^ tag[i]);
  if (diff != 0) return std::nullopt;
  recvRoc_.commit(roc, header->seq);
  replay_.mark(index);
  Bytes payload(body.begin() + static_cast<std::ptrdiff_t>(*headerLen), body.end());
  cryptPayload(recvKeys_, header->ssrc, header->seq, roc, payload);
  return std::pair{std::move(*header), std::move(payload)};
}

void MediaPipeline::rekeyRecv(std::span<const uint8_t> callKey, std::string_view peerJid) {
  SrtpKeys keys = deriveE2eSrtpKeys(callKey, participantId(peerJid));
  std::lock_guard lk(recvMtx_);
  recvKeys_ = keys;
  recvRoc_ = RecvRoc{};
  replay_ = ReplayWindow{};
}

SenderStats MediaPipeline::stats() const noexcept {
  return {packetsSent_.load(std::memory_order_relaxed), octetsSent_.load(std::memory_order_relaxed),
          rtpTimestamp_.load(std::memory_order_relaxed)};
}

}  // namespace wa::voip
