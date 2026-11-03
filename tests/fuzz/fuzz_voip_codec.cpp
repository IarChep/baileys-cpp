// Fuzz target: inbound audio payloads through the codec layer (src/voip/codec):
// the RFC 6716 header reader, the codec probe and both decoders.
// Invariants: no crash/UB; a shape stays within RFC 6716's limits; a decode
// never reports more than 120 ms and never drops a packet (lost -> concealed).
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <span>

#include "voip/codec.h"

using namespace wa::voip;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::span<const uint8_t> in(data, size);
  if (auto shape = opusPacketShape(in)) {
    if (shape->frames < 1 || shape->frames > 48 || shape->frameDurationUs * shape->frames > 120000) std::abort();
  }
  InboundCodecProbe probe;
  for (int i = 0; i < 4; ++i) (void)probe.observe(in, AudioCodec::Mlow, 960, 16000, 960);

  static auto mlow = makeAudioDecoder(AudioCodec::Mlow);
  static auto opus = makeAudioDecoder(AudioCodec::Opus);
  static int16_t pcm[kMaxAudioPacketSamples];
  for (auto* dec : {mlow.get(), opus.get()}) {
    if (!dec) continue;
    size_t n = dec->decode(in, pcm);
    if (n == 0 || n > kMaxAudioPacketSamples) std::abort();
  }
  return 0;
}
