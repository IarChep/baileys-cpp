#include "sctp/reassembly.h"

#include "utils/wrapping.h"

#include <vector>

namespace wa::sctp {

void Reassembly::clear() {
  held_ = 0;
  dataFragments_.clear();
  streams_.clear();
  ready_.clear();
}

Reassembly::Ready Reassembly::popReady() {
  Ready m = std::move(ready_.front());
  ready_.pop_front();
  return m;
}

void Reassembly::complete(Ready m, uint64_t seq, bool idata) {
  if (m.unordered) {
    ready_.push_back(std::move(m));
    return;
  }
  Stream& s = stream(m.stream);
  uint64_t& next = idata ? s.nextMid : s.nextSsn;
  auto& waiting = idata ? s.waitingMid : s.waitingSsn;
  if (seq < next) return;  // delivered already
  if (seq != next) {
    const size_t cost = m.data.size() + kEntryOverhead;
    if (waiting.try_emplace(seq, std::move(m)).second) held_ += cost;
    return;
  }
  ready_.push_back(std::move(m));
  ++next;
  for (auto it = waiting.find(next); it != waiting.end(); it = waiting.find(++next)) {
    held_ -= it->second.data.size() + kEntryOverhead;
    ready_.push_back(std::move(it->second));
    waiting.erase(it);
  }
}

void Reassembly::advance(std::pmr::map<uint64_t, Ready>& waiting, uint64_t& next, uint64_t upTo) {
  if (upTo < next) return;
  for (auto it = waiting.begin(); it != waiting.end() && it->first <= upTo; it = waiting.erase(it)) {
    held_ -= it->second.data.size() + kEntryOverhead;
    ready_.push_back(std::move(it->second));
  }
  next = upTo + 1;
  for (auto it = waiting.find(next); it != waiting.end(); it = waiting.find(++next)) {
    held_ -= it->second.data.size() + kEntryOverhead;
    ready_.push_back(std::move(it->second));
    waiting.erase(it);
  }
}

bool Reassembly::inOrderNow(uint16_t id, bool unordered, uint32_t seq, bool idata) {
  if (!ready_.empty()) return false;
  if (unordered) return true;
  Stream& s = stream(id);
  uint64_t& next = idata ? s.nextMid : s.nextSsn;
  if ((idata ? static_cast<uint32_t>(next) : static_cast<uint16_t>(next)) != seq) return false;
  advance(idata ? s.waitingMid : s.waitingSsn, next, next);
  return true;
}

void Reassembly::forget(uint64_t cumTsn64) {
  for (auto it = dataFragments_.begin(); it != dataFragments_.end() && it->first <= cumTsn64;) {
    held_ -= it->second.payload.size() + kEntryOverhead;
    it = dataFragments_.erase(it);
  }
}

void Reassembly::skipSsn(uint16_t stream, uint16_t ssn) {
  Stream& s = this->stream(stream);
  const auto delta = static_cast<int16_t>(utils::wrappingSub(ssn, static_cast<uint16_t>(s.nextSsn)));
  advance(s.waitingSsn, s.nextSsn, utils::wrappingAdd(s.nextSsn, static_cast<uint64_t>(int64_t{delta})));
}

void Reassembly::skipMid(uint16_t stream, bool unordered, uint32_t mid) {
  Stream& s = this->stream(stream);
  const auto drop = [&](const std::pair<bool, uint32_t>& key) {
    const auto it = s.idata.find(key);
    if (it == s.idata.end()) return;
    for (const auto& [fsn, f] : it->second) held_ -= f.payload.size() + kEntryOverhead;
    s.idata.erase(it);
  };
  if (unordered) {
    drop({true, mid});
    return;
  }
  const auto delta = static_cast<int32_t>(utils::wrappingSub(mid, static_cast<uint32_t>(s.nextMid)));
  const uint64_t upTo = utils::wrappingAdd(s.nextMid, static_cast<uint64_t>(int64_t{delta}));
  // Partial ordered messages at or before upTo can never complete now (bounded by what is held).
  std::vector<std::pair<bool, uint32_t>> stale;
  for (const auto& [key, frags] : s.idata) {
    if (key.first) continue;
    const auto d = static_cast<int32_t>(utils::wrappingSub(key.second, static_cast<uint32_t>(s.nextMid)));
    if (utils::wrappingAdd(s.nextMid, static_cast<uint64_t>(int64_t{d})) <= upTo) stale.push_back(key);
  }
  for (const auto& key : stale) drop(key);
  advance(s.waitingMid, s.nextMid, upTo);
}

void Reassembly::resetStream(uint16_t stream) {
  Stream& s = this->stream(stream);
  for (auto* waiting : {&s.waitingSsn, &s.waitingMid})
    for (const auto& [seq, m] : *waiting) held_ -= m.data.size() + kEntryOverhead;
  for (const auto& [key, frags] : s.idata)
    if (!key.first)
      for (const auto& [fsn, f] : frags) held_ -= f.payload.size() + kEntryOverhead;
  std::erase_if(s.idata, [](const auto& kv) { return !kv.first.first; });
  s.waitingSsn.clear();
  s.waitingMid.clear();
  s.nextSsn = s.nextMid = uint64_t{1} << 32;
}

void Reassembly::resetAllStreams() {
  for (auto& [id, s] : streams_) resetStream(id);
}

Reassembly::Result Reassembly::add(const DataChunkView& c, uint64_t tsn64) {
  Stream& s = stream(c.stream);
  // §6.5: the SSN, unwrapped against the next one this stream delivers.
  const auto ssnDelta = static_cast<int16_t>(utils::wrappingSub(c.ssn, static_cast<uint16_t>(s.nextSsn)));
  const uint64_t ssn64 = utils::wrappingAdd(s.nextSsn, static_cast<uint64_t>(int64_t{ssnDelta}));
  if (c.beginning && c.ending) {
    if (c.payload.size() > maxMessageSize_) return Result::TooLarge;
    complete({c.stream, c.ppid, c.unordered, copy(c.payload)}, ssn64, false);
    return Result::Ok;
  }
  if (!dataFragments_
           .try_emplace(tsn64, Fragment{c.stream, c.ssn, c.ppid, c.unordered, c.beginning, c.ending, copy(c.payload)})
           .second)
    return Result::Ok;
  held_ += c.payload.size() + kEntryOverhead;

  // §6.9: a message is a run of consecutive TSNs from a B fragment to an E fragment.
  // ponytail: walks the run on every fragment, O(n^2) per message; index runs if 256 KiB messages show in profiles.
  uint64_t first = tsn64;
  for (auto it = dataFragments_.find(first); !it->second.beginning;) {
    const auto prev = dataFragments_.find(first - 1);
    if (prev == dataFragments_.end()) return Result::Ok;
    it = prev;
    --first;
  }
  size_t size = 0;
  uint64_t last = first;
  for (auto it = dataFragments_.find(first);; it = dataFragments_.find(++last)) {
    if (it == dataFragments_.end() || it->second.stream != c.stream || it->second.unordered != c.unordered ||
        (last != first && it->second.beginning))
      return Result::Ok;
    size += it->second.payload.size();
    if (size > maxMessageSize_) return Result::TooLarge;
    if (it->second.ending) break;
  }
  Ready m{c.stream, dataFragments_.find(first)->second.ppid, c.unordered, std::pmr::vector<uint8_t>(memory_)};
  m.data.reserve(size);
  for (uint64_t t = first; t <= last; ++t) {
    auto node = dataFragments_.extract(t);
    m.data.insert(m.data.end(), node.mapped().payload.begin(), node.mapped().payload.end());
  }
  held_ -= size + (last - first + 1) * kEntryOverhead;
  complete(std::move(m), ssn64, false);
  return Result::Ok;
}

Reassembly::Result Reassembly::add(const IDataChunkView& c) {
  Stream& s = stream(c.stream);
  const uint64_t base = s.nextMid;
  const auto midDelta = static_cast<int32_t>(utils::wrappingSub(c.mid, static_cast<uint32_t>(base)));
  const uint64_t mid64 = utils::wrappingAdd(base, static_cast<uint64_t>(int64_t{midDelta}));
  if (c.beginning && c.ending) {
    if (c.payload.size() > maxMessageSize_) return Result::TooLarge;
    complete({c.stream, c.ppidOrFsn, c.unordered, copy(c.payload)}, mid64, true);
    return Result::Ok;
  }
  // RFC 8260 §2.1: the first fragment carries the PPID, the others their FSN.
  const uint32_t fsn = c.beginning ? 0 : c.ppidOrFsn;
  auto& frags = s.idata[{c.unordered, c.mid}];
  if (!frags
           .try_emplace(fsn, Fragment{c.stream, c.mid, c.beginning ? c.ppidOrFsn : 0, c.unordered, c.beginning,
                                      c.ending, copy(c.payload)})
           .second)
    return Result::Ok;
  held_ += c.payload.size() + kEntryOverhead;
  size_t size = 0;
  for (const auto& [f, frag] : frags) size += frag.payload.size();
  if (size > maxMessageSize_) return Result::TooLarge;
  // Complete when FSN 0 (B) through the E fragment are all here.
  const auto& lastFrag = frags.rbegin()->second;
  if (!frags.begin()->second.beginning || !lastFrag.ending || frags.rbegin()->first != frags.size() - 1)
    return Result::Ok;
  Ready m{c.stream, frags.begin()->second.ppid, c.unordered, std::pmr::vector<uint8_t>(memory_)};
  m.data.reserve(size);
  for (const auto& [f, frag] : frags) m.data.insert(m.data.end(), frag.payload.begin(), frag.payload.end());
  held_ -= size + frags.size() * kEntryOverhead;
  s.idata.erase({c.unordered, c.mid});
  complete(std::move(m), mid64, true);
  return Result::Ok;
}

}  // namespace wa::sctp
