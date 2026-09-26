#include "utils/image.h"

#include <stb_image.h>
#include <stb_image_resize2.h>
#include <stb_image_write.h>

#include <math.h>  // ::lround: older libstdc++ builds lack std::lround
#include <algorithm>
#include <cmath>
#include <memory>
#include <vector>

#include "utils/video_thumbnail.h"
#include "wa_error.h"

namespace wa::utils {

namespace {

struct Decoded {
  std::unique_ptr<unsigned char, void (*)(void*)> px{nullptr, stbi_image_free};
  int w = 0, h = 0;
};

Decoded decode(const Bytes& image) {
  Decoded d;
  int channels = 0;
  d.px.reset(stbi_load_from_memory(image.data(), static_cast<int>(image.size()), &d.w, &d.h, &channels, 3));
  if (!d.px) throw WaError(std::string("could not decode image: ") + stbi_failure_reason(), 400);
  return d;
}

Bytes resizeToJpeg(const unsigned char* px, int w, int h, int stride, int outW, int outH) {
  std::vector<unsigned char> out(static_cast<size_t>(outW) * outH * 3);
  if (!stbir_resize_uint8_linear(px, w, h, stride, out.data(), outW, outH, 0, STBIR_RGB))
    throw WaError("could not resize image", 500);
  Bytes jpeg;
  stbi_write_jpg_to_func(
      [](void* ctx, void* data, int size) {
        auto* b = static_cast<Bytes*>(ctx);
        b->insert(b->end(), static_cast<uint8_t*>(data), static_cast<uint8_t*>(data) + size);
      },
      &jpeg, outW, outH, 3, out.data(), 50);
  if (jpeg.empty()) throw WaError("could not encode JPEG", 500);
  return jpeg;
}

}  // namespace

ImageThumb extractImageThumb(const Bytes& image, int width) {
  const Decoded d = decode(image);
  const int outW = std::max(1, width);
  const int outH = std::max(1, static_cast<int>(::lround(static_cast<double>(d.h) * outW / d.w)));
  ImageThumb t;
  t.jpeg = resizeToJpeg(d.px.get(), d.w, d.h, d.w * 3, outW, outH);
  t.width = d.w;
  t.height = d.h;
  return t;
}

Bytes generateProfilePicture(const Bytes& image, int width, int height) {
  const Decoded d = decode(image);
  // sharp's default fit is "cover": crop the centre to the target aspect
  const double target = static_cast<double>(width) / height;
  int cw = d.w, ch = d.h;
  if (static_cast<double>(d.w) / d.h > target) cw = std::max(1, static_cast<int>(::lround(d.h * target)));
  else ch = std::max(1, static_cast<int>(::lround(d.w / target)));
  const int x = (d.w - cw) / 2, y = (d.h - ch) / 2;
  const unsigned char* origin = d.px.get() + (static_cast<size_t>(y) * d.w + x) * 3;
  return resizeToJpeg(origin, cw, ch, d.w * 3, width, height);
}

Bytes jpegThumbnailFromPixels(const RawFrame& frame, int width) {
  if (!frame.pixels || frame.width <= 0 || frame.height <= 0) throw WaError("empty video frame", 400);
  const int w = frame.width, h = frame.height;
  std::vector<unsigned char> rgb(static_cast<size_t>(w) * h * 3);  // packed RGB, top row first
  if (frame.format == RawFrame::Format::NV12 || frame.format == RawFrame::Format::I420) {
    const bool nv12 = frame.format == RawFrame::Format::NV12;
    const long ys = frame.stride ? frame.stride : w;
    const long cs = frame.uvStride ? frame.uvStride : (nv12 ? ys : (ys + 1) / 2);
    const uint8_t* up = frame.u ? frame.u : frame.pixels + ys * h;
    const uint8_t* vp = frame.v ? frame.v : up + cs * ((h + 1) / 2);
    auto clamp = [](int x) { return static_cast<unsigned char>(x < 0 ? 0 : x > 255 ? 255 : x); };
    for (int y = 0; y < h; ++y) {
      const uint8_t* yrow = frame.pixels + ys * y;
      const uint8_t* urow = up + cs * (y / 2);
      const uint8_t* vrow = vp + cs * (y / 2);
      unsigned char* out = rgb.data() + static_cast<size_t>(y) * w * 3;
      for (int x = 0; x < w; ++x) {
        const int c = 298 * (yrow[x] - 16);
        const int d = (nv12 ? urow[(x / 2) * 2] : urow[x / 2]) - 128;
        const int e = (nv12 ? urow[(x / 2) * 2 + 1] : vrow[x / 2]) - 128;
        out[x * 3] = clamp((c + 409 * e + 128) >> 8);
        out[x * 3 + 1] = clamp((c - 100 * d - 208 * e + 128) >> 8);
        out[x * 3 + 2] = clamp((c + 516 * d + 128) >> 8);
      }
    }
  } else {
    const int bpp = frame.format == RawFrame::Format::RGB ? 3 : 4;
    const bool bgr = frame.format == RawFrame::Format::BGRA || frame.format == RawFrame::Format::BGRX;
    const long stride = frame.stride ? frame.stride : static_cast<long>(w) * bpp;
    for (int y = 0; y < h; ++y) {
      const uint8_t* row = frame.pixels + stride * y;  // a negative stride walks up
      unsigned char* out = rgb.data() + static_cast<size_t>(y) * w * 3;
      for (int x = 0; x < w; ++x) {
        const uint8_t* px = row + static_cast<size_t>(x) * bpp;
        out[x * 3] = px[bgr ? 2 : 0];
        out[x * 3 + 1] = px[1];
        out[x * 3 + 2] = px[bgr ? 0 : 2];
      }
    }
  }
  const int outW = std::max(1, width);
  const int outH = std::max(1, static_cast<int>(::lround(static_cast<double>(h) * outW / w)));
  return resizeToJpeg(rgb.data(), w, h, w * 3, outW, outH);
}

}  // namespace wa::utils
