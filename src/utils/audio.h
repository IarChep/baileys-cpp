#pragma once
#include <optional>

#include "common.h"

// messages-media.ts getAudioDuration (Baileys: music-metadata). Reads the
// container instead of decoding: Ogg (Opus / Vorbis), MP4 / M4A, WAV and MP3
// (Xing/Info header or a frame scan). nullopt when the format is unknown.
namespace wa::utils {

[[nodiscard]] std::optional<double> getAudioDuration(const Bytes& audio);

// messages-media.ts getAudioWaveform: 64 bars (0-100) of the first channel's
// mean amplitude, scaled to the loudest. WAV (PCM 8/16/24/32-bit, float) and
// Ogg/Opus (when built with BAILEYS_WITH_OPUS); nullopt otherwise.
[[nodiscard]] std::optional<Bytes> getAudioWaveform(const Bytes& audio);

}  // namespace wa::utils
