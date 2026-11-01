// Port of whatsapp-rust wacore/src/voip/mlow/decoder.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
#include "voip/mlow/decoder.h"

#include <algorithm>
#include <cmath>
#include <utility>

#include "voip/mlow/packet.h"
#include "voip/mlow/synthesis.h"

namespace wa::voip::mlow {
namespace {

constexpr int kOutputSamplesPerMs = 16;  // the synthesis runs at 16 kHz whatever the TOC's rate

void bump(uint8_t& counter, int n = 1) { counter = static_cast<uint8_t>(std::min(counter + n, 255)); }

// A frame that produced no audio occupies its own declared duration.
size_t silenceSamps(size_t declared) { return std::clamp<size_t>(declared, 1, kMaxPacketSamples); }

// Internal 20 ms frames per packet: (ms + 10) / 20; 10 ms (half-length frames) is not implemented.
int internalFrames(int frameMs) { return frameMs > 10 ? (frameMs + 10) / 20 : 0; }

// The shipped decoder's window (WhatsAppNative.dll @ 0x180337e30 adds 4; the C fork only 2).
bool endpointIsValid(uint32_t storage, uint32_t consumed) { return storage <= consumed && consumed <= storage + 4; }

}  // namespace

void Decoder::reset() noexcept {
  state_ = {};
  backup_ = {};
  harm_ = {};
  hadError_ = false;
}

FrameReport Decoder::takeFrameReport() noexcept { return std::exchange(report_, {}); }

size_t Decoder::silence(std::span<float> out, size_t n) {
  n = std::min(n, out.size());
  std::fill_n(out.begin(), n, 0.0f);
  return n;
}

size_t Decoder::decode(std::span<const uint8_t> payload, std::span<float> out) noexcept {
  report_ = {};
  if (out.size() < kMaxPacketSamples) return 0;
  if (payload.empty()) {
    bump(report_.concealed);
    return silence(out, kFrameSamples);
  }
  if (redundancy_ > 0) {
    // The main (last) frame drives the decode, through decodeInner: it may itself be an envelope.
    const auto main = redMainFrame(payload);
    if (!main) {
      bump(report_.concealed);
      return silence(out, kFrameSamples);
    }
    return decodeInner(main->data, out);
  }
  return decodeInner(payload, out);
}

size_t Decoder::decodeInner(std::span<const uint8_t> payload, std::span<float> out) {
  // Before the TOC: read as a TOC the envelope indicator is a SID.
  return isMultiframe(payload) ? decodeMultiframe(payload, out) : decodeFrame(payload, out);
}

size_t Decoder::decodeMultiframe(std::span<const uint8_t> payload, std::span<float> out) {
  const auto frames = splitMultiframe(payload);
  const auto conceal = [&] {
    ++malformed_;
    bump(report_.concealed);
    lastPacketSamps_ = kFrameSamples;
    return silence(out, kFrameSamples);
  };
  if (!frames) return conceal();
  // Refused as a whole before anything is decoded: past 120 ms the envelope is malformed.
  size_t declared = 0;
  for (size_t i = 0; i < frames->count; ++i)
    declared +=
        silenceSamps(static_cast<size_t>(kOutputSamplesPerMs * std::max(parseToc(frames->frames[i][0]).frameMs, 0)));
  if (declared == 0 || declared > kMaxPacketSamples) return conceal();
  size_t n = 0;
  for (size_t i = 0; i < frames->count; ++i) n += decodeFrame(frames->frames[i], out.subspan(n));
  lastPacketSamps_ = declared;
  return n;
}

size_t Decoder::decodeFrame(std::span<const uint8_t> frame, std::span<float> out) {
  if (frame.empty()) {
    bump(report_.concealed);
    return silence(out, kFrameSamples);
  }
  const Toc toc = parseToc(frame[0]);
  if (toc.frameMs > 0) lastPacketSamps_ = static_cast<size_t>(kOutputSamplesPerMs * toc.frameMs);
  if (toc.stdOpus) {
    bump(report_.offPoint);
    return silence(out, silenceSamps(static_cast<size_t>(kOutputSamplesPerMs * toc.frameMs)));
  }
  // A SID is comfort noise: silence without opening the range coder (an inactive-coded frame is
  // not a SID and decodes below).
  if (toc.sid) {
    bump(report_.inactiveOrSid);
    return silence(out, silenceSamps(lastPacketSamps_));
  }
  // Another internal rate, the low-rate geometry or 10 ms would desync the range coder: dropped
  // as lost frames so the predictor keeps its last good values.
  const int frames = internalFrames(toc.frameMs);
  if (toc.sampleRate != 16000 || toc.lowRate || frames == 0) {
    ++droppedUnsupported_;
    bump(report_.offPoint);
    return silence(out, silenceSamps(lastPacketSamps_));
  }
  return decodeActiveFrame(frame, frames, toc.active, out);
}

size_t Decoder::decodeActiveFrame(std::span<const uint8_t> frame, int frames, bool active, std::span<float> out) {
  const int config = frame[0] >> 2 & 1;
  const bool lowRate = (frame[0] >> 2 & 1) != 0;
  RangeDecoder dec{frame.subspan(1)};
  // The overrun is only visible after the last internal frame; keep what the loop advances.
  backup_ = state_;

  const auto outLen = static_cast<size_t>(frames * kIntfLen);
  std::array<float, kMaxPacketSamples / 40> packetLags{};
  float avgNormBr = 0.0f;
  for (int f = 0; f < frames; ++f) {
    const LsfIndices lsf = decodeLsf(dec, state_.lstate, config, f, active);
    const PulseResult pulses = decodePulses(dec, kIntfLen, 4, active ? 1 : 0, config, lsf.stage1);
    CelpDecParams params;
    params.voiced = lsf.stage1 == 1;
    params.sfPulses = pulses.subfr;
    for (const int c : pulses.subfr) params.totalPulses += c;
    if (params.voiced) {
      const PitchResult pr = decodePitch(dec, state_.lstate, kIntfLen, 4, config, pulses.subfr);
      // lag = laginds * 0.5 + 32, clamped: one per 40-sample block.
      for (size_t b = 0; b < 8; ++b)
        params.blockLags[b] = static_cast<float>(std::fmin(pr.blockLags[b] * 0.5 + 32.0, 320.0));
      for (size_t sf = 0; sf < 4; ++sf) {
        params.acbgIdx[sf] = pr.gainIdx[sf];
        params.fcbgIdx[sf] = std::max(pr.filtIdx[sf], 0);
      }
    } else {
      const GainResult g = decodeGains(dec, 4, pulses.subfr);
      params.nrgresDbqQ14 = g.gainQ;
      params.fcbgIdx = g.nrgRes;
    }
    std::copy(params.blockLags.begin(), params.blockLags.end(), packetLags.begin() + f * 8);
    avgNormBr += normalizedBitrate(params.totalPulses, kIntfLen);

    const Nlsf nlsf =
        reconstructNlsf(lsf.stage1, config, lsf.grid, lsf.stage2,
                        state_.havePrevNlsf ? std::span<const float>(state_.prevNlsf) : std::span<const float>());
    state_.celp.synthFrame(nlsf, lsf.extra, pulses.pulses, params, lowRate, kIntfLen,
                           out.subspan(static_cast<size_t>(f) * kIntfLen).first<kIntfLen>());
    state_.prevNlsf = nlsf;
    state_.havePrevNlsf = true;
  }

  // The range decoder reads zeros past either end without flagging it: where the decode ended
  // against what the body held is the only overrun check. Concealed and rolled back (the
  // reference leaves the state advanced, but never meets such a stream).
  const auto consumed = (static_cast<uint32_t>(std::max(dec.tell(), 0)) + 7) / 8;
  if (!endpointIsValid(dec.storage(), consumed) || dec.err() != 0) {
    if (dec.err() != 0) hadError_ = true;
    state_ = backup_;
    ++malformed_;
    bump(report_.concealed);
    return silence(out, outLen);
  }
  bump(report_.decoded, frames);

  // The packet's harmonic postfilter: the final pitch comb and its 48 samples of group delay.
  harmPostfilter(harm_, out.first(outLen), std::span(packetLags).first(static_cast<size_t>(frames) * 8),
                 avgNormBr / static_cast<float>(frames));
  for (float& v : out.first(outLen)) v = std::clamp(v, -1.0f, 1.0f);
  return outLen;
}

}  // namespace wa::voip::mlow
