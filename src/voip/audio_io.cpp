#include "voip/audio_io.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <vector>

namespace wa::voip {

namespace {

uint32_t le32(const uint8_t* p) {
  return uint32_t{p[0]} | uint32_t{p[1]} << 8 | uint32_t{p[2]} << 16 | uint32_t{p[3]} << 24;
}
uint16_t le16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | p[1] << 8); }

void putLe(std::vector<uint8_t>& out, uint32_t v, int bytes) {
  for (int i = 0; i < bytes; ++i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

class WavSource final : public AudioSource {
 public:
  explicit WavSource(std::vector<float> samples) : samples_(std::move(samples)) {}
  bool read(std::span<float, kAudioFrameSamples> out) override {
    if (pos_ >= samples_.size()) return false;
    const size_t n = std::min(out.size(), samples_.size() - pos_);
    std::copy_n(samples_.begin() + static_cast<ptrdiff_t>(pos_), n, out.begin());
    std::fill(out.begin() + static_cast<ptrdiff_t>(n), out.end(), 0.0f);
    pos_ += n;
    return true;
  }

 private:
  std::vector<float> samples_;
  size_t pos_ = 0;
};

class WavRecorder final : public AudioSink {
 public:
  explicit WavRecorder(const std::filesystem::path& path) : out_(path, std::ios::binary) {
    if (!out_) throw std::runtime_error("voip: cannot create " + path.string());
    out_.write(std::string(44, '\0').data(), 44);  // the header, once the size is known
  }
  ~WavRecorder() override {
    std::vector<uint8_t> h;
    h.insert(h.end(), {'R', 'I', 'F', 'F'});
    putLe(h, 36 + bytes_, 4);
    h.insert(h.end(), {'W', 'A', 'V', 'E', 'f', 'm', 't', ' '});
    putLe(h, 16, 4);
    putLe(h, 1, 2);  // PCM
    putLe(h, 1, 2);  // mono
    putLe(h, kAudioSampleRate, 4);
    putLe(h, kAudioSampleRate * 2, 4);
    putLe(h, 2, 2);
    putLe(h, 16, 2);
    h.insert(h.end(), {'d', 'a', 't', 'a'});
    putLe(h, bytes_, 4);
    out_.seekp(0);
    out_.write(reinterpret_cast<const char*>(h.data()), static_cast<std::streamsize>(h.size()));
  }
  void write(std::span<const float, kAudioFrameSamples> pcm) override {
    std::vector<uint8_t> b;
    b.reserve(pcm.size() * 2);
    for (float x : pcm) {
      const float c = std::isfinite(x) ? std::clamp(x, -1.0f, 1.0f) : 0.0f;
      putLe(b, static_cast<uint16_t>(static_cast<int16_t>(std::lround(c * 32767.0f))), 2);
    }
    out_.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
    bytes_ += static_cast<uint32_t>(b.size());
  }

 private:
  std::ofstream out_;
  uint32_t bytes_ = 0;
};

class PcmSink final : public AudioSink {
 public:
  explicit PcmSink(std::function<void(std::span<const float>)> fn) : fn_(std::move(fn)) {}
  void write(std::span<const float, kAudioFrameSamples> pcm) override { fn_(pcm); }

 private:
  std::function<void(std::span<const float>)> fn_;
};

class AnnexBRecorder final : public VideoSink {
 public:
  explicit AnnexBRecorder(const std::filesystem::path& path) : out_(path, std::ios::binary) {
    if (!out_) throw std::runtime_error("voip: cannot create " + path.string());
  }
  void write(const VideoFrame& f) override {
    out_.write(reinterpret_cast<const char*>(f.annexB.data()), static_cast<std::streamsize>(f.annexB.size()));
  }

 private:
  std::ofstream out_;
};

}  // namespace

std::shared_ptr<VideoSink> annexBRecorder(const std::filesystem::path& path) {
  return std::make_shared<AnnexBRecorder>(path);
}

std::shared_ptr<AudioSource> wavSource(const std::filesystem::path& path) {
  const auto fail = [&](const char* why) { return std::runtime_error("voip: " + path.string() + ": " + why); };
  std::ifstream in(path, std::ios::binary);
  if (!in) throw fail("cannot open");
  const std::vector<uint8_t> b((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  if (b.size() < 12 || std::memcmp(b.data(), "RIFF", 4) != 0 || std::memcmp(b.data() + 8, "WAVE", 4) != 0)
    throw fail("not a WAV file");
  bool fmtOk = false;
  for (size_t at = 12; at + 8 <= b.size();) {
    const uint32_t len = le32(b.data() + at + 4);
    const uint8_t* body = b.data() + at + 8;
    if (len > b.size() - at - 8) throw fail("truncated");
    if (std::memcmp(b.data() + at, "fmt ", 4) == 0 && len >= 16) {
      fmtOk = le16(body) == 1 && le16(body + 2) == 1 && le32(body + 4) == kAudioSampleRate && le16(body + 14) == 16;
      if (!fmtOk) throw fail("not 16 kHz mono 16-bit PCM");
    } else if (std::memcmp(b.data() + at, "data", 4) == 0) {
      if (!fmtOk) throw fail("data before fmt");
      std::vector<float> samples(len / 2);
      for (size_t i = 0; i < samples.size(); ++i) samples[i] = static_cast<int16_t>(le16(body + 2 * i)) / 32768.0f;
      return std::make_shared<WavSource>(std::move(samples));
    }
    at += 8 + len + (len & 1);  // chunks are word-aligned
  }
  throw fail("no data chunk");
}

std::shared_ptr<AudioSink> wavRecorder(const std::filesystem::path& path) {
  return std::make_shared<WavRecorder>(path);
}

std::shared_ptr<AudioSink> pcmSink(std::function<void(std::span<const float>)> fn) {
  return std::make_shared<PcmSink>(std::move(fn));
}

}  // namespace wa::voip
