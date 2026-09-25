#include "utils/image.h"

#include <stb_image.h>
#include <stb_image_resize2.h>
#include <stb_image_write.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <cmath>
#include <memory>

#include "crypto/cipher.h"
#include "logger.h"
#include "wa_error.h"

#ifndef _WIN32
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;
#endif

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

std::optional<Bytes> extractVideoThumb(const Bytes& video, int width, const std::string& ffmpegPath) {
#ifdef _WIN32
  (void)video, (void)width, (void)ffmpegPath;
  return std::nullopt;
#else
  namespace fs = std::filesystem;
  std::error_code ec;
  const fs::path dir = fs::temp_directory_path(ec);
  if (ec) return std::nullopt;
  const std::string tag = toHex(crypto::randomBytes(8));
  const fs::path in = dir / ("baileys-vid-" + tag);
  const fs::path out = dir / ("baileys-thumb-" + tag + ".jpg");
  struct Cleanup {
    fs::path a, b;
    ~Cleanup() {
      std::error_code e;
      fs::remove(a, e);
      fs::remove(b, e);
    }
  } cleanup{in, out};
  {
    std::ofstream f(in, std::ios::binary);
    f.write(reinterpret_cast<const char*>(video.data()), static_cast<std::streamsize>(video.size()));
    if (!f) return std::nullopt;
  }
  // ffmpeg -ss 00:00:00 -i IN -y -vf scale=W:-1 -vframes 1 -f image2 OUT
  // (argv, not a shell: paths never get interpreted)
  const std::string exe = ffmpegPath.empty() ? "ffmpeg" : ffmpegPath;
  const std::string scale = "scale=" + std::to_string(width) + ":-1";
  const std::string inS = in.string(), outS = out.string();
  std::vector<std::string> args = {exe,  "-ss",  "00:00:00", "-i",     inS,  "-y",   "-vf",
                                   scale, "-vframes", "1",   "-f", "image2", outS};
  std::vector<char*> argv;
  for (auto& a : args) argv.push_back(a.data());
  argv.push_back(nullptr);

  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  // ffmpeg's banner/progress would land on our stdout/stderr
  posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
  posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
  pid_t pid = 0;
  const int rc = posix_spawnp(&pid, exe.c_str(), &actions, nullptr, argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
  if (rc != 0) {
    log::debug("could not generate video thumb: cannot run " + exe);
    return std::nullopt;
  }
  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    log::debug("could not generate video thumb: ffmpeg failed");
    return std::nullopt;
  }
  std::ifstream f(out, std::ios::binary);
  if (!f) return std::nullopt;
  Bytes jpeg((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  if (jpeg.empty()) return std::nullopt;
  return jpeg;
#endif
}

}  // namespace wa::utils
