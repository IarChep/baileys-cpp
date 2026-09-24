#include "utils/audio.h"

#include <cstring>

namespace wa::utils {

namespace {

uint32_t be32(const uint8_t* p) { return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3]; }
uint64_t be64(const uint8_t* p) { return (uint64_t(be32(p)) << 32) | be32(p + 4); }
uint32_t le32(const uint8_t* p) { return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24); }
uint16_t le16(const uint8_t* p) { return uint16_t(p[0] | (p[1] << 8)); }
uint64_t le64(const uint8_t* p) { return uint64_t(le32(p)) | (uint64_t(le32(p + 4)) << 32); }

// Ogg: last page's granule position over the codec's rate (Opus: 48 kHz,
// minus pre-skip; Vorbis: identification header's rate).
std::optional<double> oggDuration(const Bytes& b) {
  if (b.size() < 28 || std::memcmp(b.data(), "OggS", 4) != 0) return std::nullopt;
  // first page's packet: OpusHead or \x01vorbis
  const size_t segs = b[26];
  const size_t firstPacket = 27 + segs;
  if (firstPacket + 19 > b.size()) return std::nullopt;
  double rate = 0;
  uint64_t preSkip = 0;
  if (std::memcmp(b.data() + firstPacket, "OpusHead", 8) == 0) {
    rate = 48000;
    preSkip = le16(b.data() + firstPacket + 10);
  } else if (std::memcmp(b.data() + firstPacket, "\x01vorbis", 7) == 0 && firstPacket + 16 <= b.size()) {
    rate = le32(b.data() + firstPacket + 12);
  }
  if (rate <= 0) return std::nullopt;
  uint64_t granule = 0;
  bool found = false;
  for (size_t i = b.size() >= 27 ? b.size() - 27 : 0;; --i) {  // last "OggS" page
    if (std::memcmp(b.data() + i, "OggS", 4) == 0) {
      granule = le64(b.data() + i + 6);
      found = granule != ~uint64_t(0);
      if (found) break;
    }
    if (i == 0) break;
  }
  if (!found || granule < preSkip) return std::nullopt;
  return double(granule - preSkip) / rate;
}

// MP4: moov/mvhd timescale + duration.
std::optional<double> mp4Duration(const Bytes& b) {
  auto findBox = [&](size_t from, size_t to, const char* type) -> std::pair<size_t, size_t> {
    size_t i = from;
    while (i + 8 <= to) {
      uint64_t size = be32(b.data() + i);
      size_t header = 8;
      if (size == 1 && i + 16 <= to) {
        size = be64(b.data() + i + 8);
        header = 16;
      } else if (size == 0) {
        size = to - i;
      }
      if (size < header || i + size > to) return {0, 0};
      if (std::memcmp(b.data() + i + 4, type, 4) == 0) return {i + header, i + size};
      i += size;
    }
    return {0, 0};
  };
  if (b.size() < 12 || std::memcmp(b.data() + 4, "ftyp", 4) != 0) return std::nullopt;
  auto [moovStart, moovEnd] = findBox(0, b.size(), "moov");
  if (!moovEnd) return std::nullopt;
  auto [mvhd, mvhdEnd] = findBox(moovStart, moovEnd, "mvhd");
  if (!mvhdEnd || mvhd + 32 > mvhdEnd) return std::nullopt;
  const uint8_t version = b[mvhd];
  uint32_t timescale;
  uint64_t duration;
  if (version == 1) {
    timescale = be32(b.data() + mvhd + 20);
    duration = be64(b.data() + mvhd + 24);
  } else {
    timescale = be32(b.data() + mvhd + 12);
    duration = be32(b.data() + mvhd + 16);
  }
  if (!timescale) return std::nullopt;
  return double(duration) / timescale;
}

// WAV: data chunk size over the byte rate.
std::optional<double> wavDuration(const Bytes& b) {
  if (b.size() < 12 || std::memcmp(b.data(), "RIFF", 4) != 0 || std::memcmp(b.data() + 8, "WAVE", 4) != 0)
    return std::nullopt;
  uint32_t byteRate = 0;
  for (size_t i = 12; i + 8 <= b.size();) {
    const uint32_t size = le32(b.data() + i + 4);
    if (std::memcmp(b.data() + i, "fmt ", 4) == 0 && i + 20 <= b.size()) byteRate = le32(b.data() + i + 16);
    if (std::memcmp(b.data() + i, "data", 4) == 0) {
      if (!byteRate) return std::nullopt;
      const uint64_t dataSize = std::min<uint64_t>(size, b.size() - i - 8);
      return double(dataSize) / byteRate;
    }
    i += 8 + size + (size & 1);
  }
  return std::nullopt;
}

// MP3: Xing/Info frame count, else a scan summing every frame's samples.
std::optional<double> mp3Duration(const Bytes& b) {
  size_t i = 0;
  if (b.size() >= 10 && std::memcmp(b.data(), "ID3", 3) == 0)
    i = 10 + ((b[6] & 0x7f) << 21 | (b[7] & 0x7f) << 14 | (b[8] & 0x7f) << 7 | (b[9] & 0x7f));
  static const int kBitrates[2][3][16] = {
      {{0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448, 0},
       {0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 0},
       {0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0}},
      {{0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256, 0},
       {0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0},
       {0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0}}};
  static const int kRates[4][3] = {{11025, 12000, 8000}, {0, 0, 0}, {22050, 24000, 16000}, {44100, 48000, 32000}};
  double seconds = 0;
  bool first = true;
  int frames = 0;
  while (i + 4 <= b.size()) {
    const uint8_t* h = b.data() + i;
    if (h[0] != 0xff || (h[1] & 0xe0) != 0xe0) {
      if (frames) break;  // trailing tags
      ++i;
      continue;
    }
    const int versionBits = (h[1] >> 3) & 3;  // 3 = MPEG1, 2 = MPEG2, 0 = MPEG2.5
    const int layerBits = (h[1] >> 1) & 3;     // 3 = I, 2 = II, 1 = III
    const int bitrateIdx = h[2] >> 4, rateIdx = (h[2] >> 2) & 3, padding = (h[2] >> 1) & 1;
    if (versionBits == 1 || layerBits == 0 || bitrateIdx == 0 || bitrateIdx == 15 || rateIdx == 3) {
      ++i;
      continue;
    }
    const int layer = 4 - layerBits;  // 1..3
    const bool mpeg1 = versionBits == 3;
    const int bitrate = kBitrates[mpeg1 ? 0 : 1][layer - 1][bitrateIdx] * 1000;
    const int rate = kRates[versionBits][rateIdx];
    const int samples = layer == 1 ? 384 : (layer == 3 && !mpeg1) ? 576 : 1152;
    const size_t frameLen =
        layer == 1 ? size_t((12 * bitrate / rate + padding) * 4) : size_t(samples / 8 * bitrate / rate + padding);
    if (!frameLen) break;
    if (first) {  // Xing / Info header in the first frame
      first = false;
      const int sideInfo = mpeg1 ? (((h[3] >> 6) == 3) ? 17 : 32) : (((h[3] >> 6) == 3) ? 9 : 17);
      const size_t x = i + 4 + sideInfo;
      if (x + 12 <= b.size() && (std::memcmp(b.data() + x, "Xing", 4) == 0 || std::memcmp(b.data() + x, "Info", 4) == 0) &&
          (be32(b.data() + x + 4) & 1))
        return double(be32(b.data() + x + 8)) * samples / rate;
    }
    seconds += double(samples) / rate;
    ++frames;
    i += frameLen;
  }
  if (frames < 2) return std::nullopt;
  return seconds;
}

}  // namespace

std::optional<double> getAudioDuration(const Bytes& audio) {
  if (auto d = oggDuration(audio)) return d;
  if (auto d = mp4Duration(audio)) return d;
  if (auto d = wavDuration(audio)) return d;
  return mp3Duration(audio);
}

}  // namespace wa::utils
