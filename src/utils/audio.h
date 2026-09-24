#pragma once
#include <optional>

#include "common.h"

// messages-media.ts getAudioDuration (Baileys: music-metadata). Reads the
// container instead of decoding: Ogg (Opus / Vorbis), MP4 / M4A, WAV and MP3
// (Xing/Info header or a frame scan). nullopt when the format is unknown.
namespace wa::utils {

std::optional<double> getAudioDuration(const Bytes& audio);

}  // namespace wa::utils
