#pragma once
#include <optional>
#include <string>

#include "common.h"

// messages-media.ts image processing (Baileys uses sharp or jimp; this uses
// stb): thumbnails and profile pictures. JPEG, PNG, GIF and BMP inputs.
namespace wa::utils {

struct ImageThumb {
  Bytes jpeg;                 // JPEG, quality 50
  int width = 0, height = 0;  // of the original image
};
// extractImageThumb: `width` wide, aspect kept. Throws WaError (400) when the
// image cannot be decoded.
[[nodiscard]] ImageThumb extractImageThumb(const Bytes& image, int width = 32);

// extractVideoThumb: Baileys' name for the ffmpeg route
// (makeFfmpegVideoThumbnailer, utils/video_thumbnail.h): the first frame,
// `width` wide, as JPEG; nullopt without a working ffmpeg.
[[nodiscard]] std::optional<Bytes> extractVideoThumb(const Bytes& video, int width = 32,
                                                     const std::string& ffmpegPath = "");

// generateProfilePicture: centre-cropped to the target aspect, resized to
// width x height (default 640x640), JPEG quality 50.
[[nodiscard]] Bytes generateProfilePicture(const Bytes& image, int width = 640, int height = 640);

}  // namespace wa::utils
