#include "sctp/reassembly.h"

#include "utils/wrapping.h"

namespace wa::sctp {

void Reassembly::clear() {
  held_ = 0;
  dataFragments_.clear();
  streams_.clear();
  ready_.clear();
}

Message Reassembly::popReady() {
  Message m = std::move(ready_.front());
  ready_.pop_front();
  return m;
}

void Reassembly::complete(Message m, uint64_t seq, bool idata) {
  if (m.unordered) {
    ready_.push_back(std::move(m));
    return;
  }
  Stream& s = streams_[m.stream];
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

Reassembly::Result Reassembly::add(const DataChunkView& c, uint64_t tsn64) {
  Stream& s = streams_[c.stream];
  // §6.5: the SSN, unwrapped against the next one this stream delivers.
  const auto ssnDelta = static_cast<int16_t>(utils::wrappingSub(c.ssn, static_cast<uint16_t>(s.nextSsn)));
  const uint64_t ssn64 = utils::wrappingAdd(s.nextSsn, static_cast<uint64_t>(int64_t{ssnDelta}));
  if (c.beginning && c.ending) {
    if (c.payload.size() > maxMessageSize_) return Result::TooLarge;
    complete({c.stream, c.ppid, c.unordered, Bytes(c.payload.begin(), c.payload.end())}, ssn64, false);
    return Result::Ok;
  }
  if (!dataFragments_
           .try_emplace(tsn64, Fragment{c.stream, c.ssn, c.ppid, c.unordered, c.beginning, c.ending,
                                        Bytes(c.payload.begin(), c.payload.end())})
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
  Message m{c.stream, dataFragments_.find(first)->second.ppid, c.unordered, {}};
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
  Stream& s = streams_[c.stream];
  const uint64_t base = s.nextMid;
  const auto midDelta = static_cast<int32_t>(utils::wrappingSub(c.mid, static_cast<uint32_t>(base)));
  const uint64_t mid64 = utils::wrappingAdd(base, static_cast<uint64_t>(int64_t{midDelta}));
  if (c.beginning && c.ending) {
    if (c.payload.size() > maxMessageSize_) return Result::TooLarge;
    complete({c.stream, c.ppidOrFsn, c.unordered, Bytes(c.payload.begin(), c.payload.end())}, mid64, true);
    return Result::Ok;
  }
  // RFC 8260 §2.1: the first fragment carries the PPID, the others their FSN.
  const uint32_t fsn = c.beginning ? 0 : c.ppidOrFsn;
  auto& frags = s.idata[{c.unordered, c.mid}];
  if (!frags
           .try_emplace(fsn, Fragment{c.stream, c.mid, c.beginning ? c.ppidOrFsn : 0, c.unordered, c.beginning,
                                      c.ending, Bytes(c.payload.begin(), c.payload.end())})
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
  Message m{c.stream, frags.begin()->second.ppid, c.unordered, {}};
  m.data.reserve(size);
  for (const auto& [f, frag] : frags) m.data.insert(m.data.end(), frag.payload.begin(), frag.payload.end());
  held_ -= size + frags.size() * kEntryOverhead;
  s.idata.erase({c.unordered, c.mid});
  complete(std::move(m), mid64, true);
  return Result::Ok;
}

}  // namespace wa::sctp
