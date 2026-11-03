#include "voip/h264.h"

#include <algorithm>

#include "utils/wrapping.h"

namespace wa::voip {

namespace {

constexpr uint8_t kStapA = 24, kFuA = 28;
constexpr size_t kFuFragmentMax = kH264SingleNalMax - 2;
constexpr uint8_t kStartCode[] = {0, 0, 0, 1};

bool isSlice(uint8_t type) { return type >= 1 && type <= 5; }

// Offset of the next 00 00 01 at or after `from`, or npos.
size_t findStartCode(std::span<const uint8_t> b, size_t from) {
  for (size_t i = from; i + 2 < b.size(); ++i)
    if (b[i] == 0 && b[i + 1] == 0 && b[i + 2] == 1) return i;
  return std::string::npos;
}

std::span<const uint8_t> trimZeros(std::span<const uint8_t> nal) {
  while (!nal.empty() && nal.back() == 0) nal = nal.first(nal.size() - 1);
  return nal;
}

void fragment(std::span<const uint8_t> nal, std::vector<Bytes>& out) {
  const uint8_t indicator = static_cast<uint8_t>((nal[0] & 0xe0) | kFuA), type = nal[0] & 0x1f;
  auto body = nal.subspan(1);
  const size_t n = (body.size() + kFuFragmentMax - 1) / kFuFragmentMax;
  const size_t base = body.size() / n, longer = body.size() % n;  // even split, as WhatsApp's senders do
  for (size_t i = 0; i < n; ++i) {
    const size_t len = base + (i < longer ? 1 : 0);
    Bytes p{indicator, static_cast<uint8_t>(type | (i == 0 ? 0x80 : 0) | (i + 1 == n ? 0x40 : 0))};
    p.insert(p.end(), body.begin(), body.begin() + static_cast<ptrdiff_t>(len));
    body = body.subspan(len);
    out.push_back(std::move(p));
  }
}

}  // namespace

std::vector<std::span<const uint8_t>> splitAnnexB(std::span<const uint8_t> annexB) {
  std::vector<std::span<const uint8_t>> nals;
  size_t at = findStartCode(annexB, 0);
  while (at != std::string::npos) {
    const size_t begin = at + 3, next = findStartCode(annexB, begin);
    auto nal = trimZeros(annexB.subspan(begin, (next == std::string::npos ? annexB.size() : next) - begin));
    if (!nal.empty()) nals.push_back(nal);
    at = next;
  }
  return nals;
}

uint8_t nalType(std::span<const uint8_t> nal) noexcept { return nal.empty() ? 0 : nal[0] & 0x1f; }

bool auHasIdr(std::span<const uint8_t> annexB) {
  return std::ranges::any_of(splitAnnexB(annexB), [](auto n) { return nalType(n) == kNalIdr; });
}

std::vector<Bytes> packetizeAu(std::span<const uint8_t> annexB) {
  std::vector<Bytes> out;
  Bytes stap;  // an open STAP-A of parameter sets; its indicator is patched at flush
  uint8_t stapF = 0, stapNri = 0;
  const auto flush = [&] {
    if (stap.empty()) return;
    stap[0] = static_cast<uint8_t>(stapF | stapNri | kStapA);
    out.push_back(std::move(stap));
    stap.clear();
  };
  bool seenSlice = false;
  for (auto nal : splitAnnexB(annexB)) {
    const uint8_t type = nalType(nal);
    // an encoder's AUD, and SEI ahead of the picture, no decoder needs
    if (type == kNalAud || (type == kNalSei && !seenSlice)) continue;
    if (isSlice(type)) {
      flush();
      seenSlice = true;
      if (nal.size() <= kH264SingleNalMax) out.emplace_back(nal.begin(), nal.end());
      else fragment(nal, out);
      continue;
    }
    const size_t cost = 2 + nal.size();
    if (!stap.empty() && stap.size() + cost > kH264SingleNalMax) flush();
    if (stap.empty() && cost >= kH264SingleNalMax) {  // too big for any aggregate
      if (nal.size() <= kH264SingleNalMax) out.emplace_back(nal.begin(), nal.end());
      else fragment(nal, out);
      continue;
    }
    if (stap.empty()) {
      stap.push_back(0);
      stapF = stapNri = 0;
    }
    stapF |= nal[0] & 0x80;
    stapNri = std::max<uint8_t>(stapNri, nal[0] & 0x60);
    stap.push_back(static_cast<uint8_t>(nal.size() >> 8));
    stap.push_back(static_cast<uint8_t>(nal.size()));
    stap.insert(stap.end(), nal.begin(), nal.end());
  }
  flush();
  return out;
}

// ---------------------------------------------------------------- depacketizer

void H264Depacketizer::dropPartial() {
  au_.clear();
  fu_.clear();
  fuOpen_ = auOpen_ = false;
}

void H264Depacketizer::loss(Result& r) {
  dropPartial();
  if (!needIdr_) r.keyframeNeeded = true;  // once per loss episode
  needIdr_ = true;
}

void H264Depacketizer::appendNal(std::span<const uint8_t> nal, Result& r) {
  if (nal.empty()) return;
  if (au_.size() + 4 + nal.size() > kH264MaxAccessUnit) return loss(r);
  au_.insert(au_.end(), std::begin(kStartCode), std::end(kStartCode));
  au_.insert(au_.end(), nal.begin(), nal.end());
}

void H264Depacketizer::complete(Result& r) {
  if (!au_.empty() && (!needIdr_ || auHasIdr(au_))) {
    needIdr_ = false;
    r.accessUnits.push_back({std::move(au_), auTimestamp_});
  }
  lastCompleted_ = auTimestamp_;
  dropPartial();
}

H264Depacketizer::Result H264Depacketizer::push(uint16_t seq, uint32_t timestamp, bool marker,
                                                std::span<const uint8_t> payload) {
  Result r;
  if (nextSeq_) {
    const uint16_t ahead = utils::wrappingSub(seq, *nextSeq_);
    if (ahead >= 0x8000) return r;  // late or duplicate: its access unit is gone
    if (ahead != 0) loss(r);
  }
  nextSeq_ = utils::wrappingAdd(seq, uint16_t{1});
  const auto older = [](uint32_t a, uint32_t b) { return utils::wrappingSub(a, b) >= 0x80000000u; };
  if (lastCompleted_ && (timestamp == *lastCompleted_ || older(timestamp, *lastCompleted_))) return r;
  if (auOpen_ && timestamp != auTimestamp_) {
    if (older(timestamp, auTimestamp_)) return r;
    complete(r);  // the marker never came: a new picture closes the last one
  }
  if (!auOpen_) {
    auOpen_ = true;
    auTimestamp_ = timestamp;
  }

  const uint8_t type = nalType(payload);
  if (type >= 1 && type <= 23) {
    fuOpen_ = false;  // a fragmented NAL without its end is lost
    appendNal(payload, r);
  } else if (type == kStapA) {
    fuOpen_ = false;
    auto body = payload.subspan(1);
    while (body.size() >= 2) {
      const size_t len = size_t{body[0]} << 8 | body[1];
      if (len == 0 || len > body.size() - 2) break;
      appendNal(body.subspan(2, len), r);
      body = body.subspan(2 + len);
    }
  } else if (type == kFuA && payload.size() >= 2) {
    const uint8_t header = payload[1];
    if (header & 0x80) {
      fu_.assign(1, static_cast<uint8_t>((payload[0] & 0xe0) | (header & 0x1f)));
      fuOpen_ = true;
    }
    if (fuOpen_) {  // a middle or end fragment without its start is ignored
      if (fu_.size() + payload.size() - 2 > kH264MaxAccessUnit) {
        loss(r);
      } else {
        fu_.insert(fu_.end(), payload.begin() + 2, payload.end());
        if (header & 0x40) {
          fuOpen_ = false;
          appendNal(fu_, r);
        }
      }
    }
  }
  if (marker && auOpen_) complete(r);
  return r;
}

// ---------------------------------------------------------------- splitter

void AccessUnitSplitter::addNal(std::span<const uint8_t> nal, std::vector<Bytes>& out) {
  if (nal.empty()) return;
  const uint8_t type = nalType(nal);
  const bool newPicture = isSlice(type) ? nal.size() > 1 && (nal[1] & 0x80) != 0 : true;
  if (auHasSlice_ && newPicture) {  // a delimiter, parameter set or first slice after a picture
    out.push_back(std::move(au_));
    au_.clear();
    auHasSlice_ = false;
  }
  au_.insert(au_.end(), std::begin(kStartCode), std::end(kStartCode));
  au_.insert(au_.end(), nal.begin(), nal.end());
  auHasSlice_ |= isSlice(type);
}

std::vector<Bytes> AccessUnitSplitter::push(std::span<const uint8_t> bytes) {
  std::vector<Bytes> out;
  pending_.insert(pending_.end(), bytes.begin(), bytes.end());
  size_t at = findStartCode(pending_, 0);
  if (at == std::string::npos) return out;
  for (size_t next; (next = findStartCode(pending_, at + 3)) != std::string::npos; at = next)
    addNal(trimZeros(std::span(pending_).subspan(at + 3, next - at - 3)), out);
  pending_.erase(pending_.begin(), pending_.begin() + static_cast<ptrdiff_t>(at));  // keep the open NAL
  return out;
}

std::vector<Bytes> AccessUnitSplitter::flush() {
  std::vector<Bytes> out;
  if (size_t at = findStartCode(pending_, 0); at != std::string::npos)
    addNal(trimZeros(std::span(pending_).subspan(at + 3)), out);
  pending_.clear();
  if (!au_.empty()) out.push_back(std::move(au_));
  au_.clear();
  auHasSlice_ = false;
  return out;
}

}  // namespace wa::voip
