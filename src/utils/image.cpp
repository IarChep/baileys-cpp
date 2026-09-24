#include "utils/image.h"

#include <stb_image.h>
#include <stb_image_resize2.h>
#include <stb_image_write.h>

#include <algorithm>
#include <cmath>
#include <memory>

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
  const int outH = std::max(1, static_cast<int>(std::lround(static_cast<double>(d.h) * outW / d.w)));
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
  if (static_cast<double>(d.w) / d.h > target) cw = std::max(1, static_cast<int>(std::lround(d.h * target)));
  else ch = std::max(1, static_cast<int>(std::lround(d.w / target)));
  const int x = (d.w - cw) / 2, y = (d.h - ch) / 2;
  const unsigned char* origin = d.px.get() + (static_cast<size_t>(y) * d.w + x) * 3;
  return resizeToJpeg(origin, cw, ch, d.w * 3, width, height);
}

}  // namespace wa::utils
