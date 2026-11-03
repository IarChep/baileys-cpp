#pragma once
// Call audio from and to files and callbacks: WAV (16 kHz mono 16-bit PCM, the
// call's own format, nothing is resampled) and a PCM callback sink.
#include <filesystem>
#include <functional>
#include <memory>
#include <span>

#include "voip/call.h"

namespace wa::voip {

// Plays the file once; read() is false from its end on. Throws std::runtime_error
// for anything but a 16 kHz mono 16-bit PCM WAV.
[[nodiscard]] std::shared_ptr<AudioSource> wavSource(const std::filesystem::path& path);
// Records into a 16 kHz mono 16-bit WAV, completed when the last reference goes.
// Throws std::runtime_error when the file cannot be created.
[[nodiscard]] std::shared_ptr<AudioSink> wavRecorder(const std::filesystem::path& path);
// Hands every frame to `fn` (on the media thread).
[[nodiscard]] std::shared_ptr<AudioSink> pcmSink(std::function<void(std::span<const float>)> fn);

// Appends each received access unit to a raw H.264 Annex B file (plays with ffplay -f h264,
// remuxes with ffmpeg -f h264 -i FILE -c copy out.mp4). Throws std::runtime_error when the
// file cannot be created.
[[nodiscard]] std::shared_ptr<VideoSink> annexBRecorder(const std::filesystem::path& path);

}  // namespace wa::voip
