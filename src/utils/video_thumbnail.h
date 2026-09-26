#pragma once
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "common.h"

// Video thumbnails (Baileys' generateThumbnail for videos). Baileys runs the
// ffmpeg executable; here that is one implementation of VideoThumbnailer
// among others, and an application can plug in its own one built on the
// platform's media API (Android MediaMetadataRetriever / MediaCodec, iOS
// AVAssetImageGenerator, a hardware decoder on an embedded board, ...):
//
//   struct MyThumbnailer : wa::utils::VideoThumbnailer {
//     std::optional<wa::Bytes> thumbnail(const wa::utils::VideoSource& video, int width) override {
//       wa::utils::VideoFile file(video);             // if the API wants a path
//       RawFrame frame = decodeFirstFrame(file.path());  // your platform call
//       return wa::utils::jpegThumbnailFromPixels(frame, width);
//     }
//   };
//   cfg.videoThumbnailer = std::make_shared<MyThumbnailer>();
namespace wa::utils {

// The video a thumbnail is wanted for. `filePath` is set when the media was
// given as a file (MediaInput::fromFile), so file-based APIs can use it
// directly instead of a copy.
struct VideoSource {
  const Bytes& data;
  std::string filePath;
};

class VideoThumbnailer {
 public:
  virtual ~VideoThumbnailer() = default;
  // A JPEG of the first frame, `width` pixels wide with the aspect ratio kept
  // (WhatsApp shows it blurred until the video loads; Baileys uses 32 px).
  // nullopt when it cannot make one (unknown codec, no decoder, ...): the
  // video is then sent without a thumbnail, as in Baileys. Exceptions count
  // as nullopt. Called on the thread that sends the message, possibly on
  // several threads at once.
  [[nodiscard]] virtual std::optional<Bytes> thumbnail(const VideoSource& video, int width) = 0;
};

// Wraps a function as a VideoThumbnailer.
[[nodiscard]] std::shared_ptr<VideoThumbnailer> makeVideoThumbnailer(
    std::function<std::optional<Bytes>(const VideoSource& video, int width)> fn);

// Tries each one in order until one returns a thumbnail (null entries are
// skipped).
[[nodiscard]] std::shared_ptr<VideoThumbnailer> makeFallbackVideoThumbnailer(
    std::vector<std::shared_ptr<VideoThumbnailer>> chain);

// Runs the `ffmpeg` executable like Baileys:
//   ffmpeg -ss 00:00:00 -i IN -y -vf scale=W:-1 -vframes 1 -f image2 OUT
// `executable`: a path, or a name looked up in PATH. nullopt when ffmpeg is
// missing or fails. POSIX (posix_spawn) and Windows (CreateProcess).
[[nodiscard]] std::shared_ptr<VideoThumbnailer> makeFfmpegVideoThumbnailer(std::string executable = "ffmpeg");

// Linux and other desktops: GStreamer (playbin + appsink), decoding with
// whatever plugins are installed (gst-libav, openh264, VA-API, v4l2 on
// boards with a hardware decoder, ...). nullptr unless the library was built
// with -DBAILEYS_WITH_GSTREAMER=ON.
[[nodiscard]] std::shared_ptr<VideoThumbnailer> makeGStreamerVideoThumbnailer();

// Windows: Media Foundation (IMFSourceReader), the system's decoders (H.264
// always, HEVC/VP9/AV1 with the Store extensions). nullptr on other systems.
[[nodiscard]] std::shared_ptr<VideoThumbnailer> makeMediaFoundationVideoThumbnailer();

// What Config::videoThumbnailer starts as: Media Foundation (Windows), then
// GStreamer (when built in), then the ffmpeg executable. Shared, stateless.
[[nodiscard]] std::shared_ptr<VideoThumbnailer> defaultVideoThumbnailer();

// ---- helpers for implementations

// A decoded frame as a platform API hands it over: packed RGB/BGR, or
// planar YUV 4:2:0 (what hardware decoders produce: Android MediaCodec,
// Media Foundation, VA-API/V4L2 give NV12 or I420), BT.601 limited range.
struct RawFrame {
  enum class Format { RGB, RGBA, BGRA, BGRX, NV12, I420 };
  const uint8_t* pixels = nullptr;  // packed pixels, or the Y plane
  int width = 0, height = 0;
  int stride = 0;  // bytes per row (of Y for YUV); 0 = tightly packed. For packed
                   // formats a negative stride means bottom-up rows starting at
                   // `pixels` (the last row in memory comes first).
  Format format = Format::RGB;
  // YUV chroma planes. Null = right after the previous plane (Y is `height`
  // rows of `stride`): NV12 has one interleaved UV plane in `u`, I420 has U
  // then V. uvStride 0 = stride (NV12) or stride / 2 (I420).
  const uint8_t* u = nullptr;
  const uint8_t* v = nullptr;
  int uvStride = 0;
};

// Scales the frame to `width` (aspect kept) and encodes it as JPEG, quality
// 50 like Baileys' thumbnails. Throws WaError for an empty frame.
[[nodiscard]] Bytes jpegThumbnailFromPixels(const RawFrame& frame, int width);

// A file with the video, for APIs that want a path: `source.filePath` when
// set, otherwise a temporary copy removed by the destructor.
class VideoFile {
 public:
  explicit VideoFile(const VideoSource& source, const std::string& extension = ".mp4");
  ~VideoFile();
  VideoFile(const VideoFile&) = delete;
  VideoFile& operator=(const VideoFile&) = delete;
  [[nodiscard]] const std::string& path() const noexcept { return path_; }
  [[nodiscard]] bool temporary() const noexcept { return temporary_; }

 private:
  std::string path_;
  bool temporary_ = false;
};

}  // namespace wa::utils
