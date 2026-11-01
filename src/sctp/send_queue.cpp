#include "sctp/send_queue.h"

#include <algorithm>

#include "utils/wrapping.h"

namespace wa::sctp {

void SendQueue::setPriority(uint16_t stream, uint16_t priority) {
  streams_[stream].priority = std::max<uint16_t>(priority, 1);
}

void SendQueue::push(OutMessage m) {
  Stream& s = streams_[m.stream];
  if (s.queue.empty()) s.finish = std::max(s.finish, virtualTime_);  // WFQ: no credit for idle time
  s.buffered += m.data.size();
  total_ += m.data.size();
  m.order = order_++;
  s.queue.push_back(std::make_shared<OutMessage>(std::move(m)));
}

void SendQueue::clear() {
  streams_.clear();
  current_.reset();
  lastStream_ = 0xffff;
  virtualTime_ = 0;
  total_ = 0;
}

size_t SendQueue::buffered(uint16_t stream) const {
  const auto it = streams_.find(stream);
  return it == streams_.end() ? 0 : it->second.buffered;
}

bool SendQueue::drained(uint16_t stream) const {
  const auto it = streams_.find(stream);
  return it == streams_.end() || !eligible(it->second);
}

void SendQueue::pause(std::span<const uint16_t> streams) {
  for (uint16_t s : streams)
    if (auto& from = streams_[s].pausedFrom; !from) from = order_;
}

void SendQueue::resume(std::span<const uint16_t> streams) {
  for (uint16_t s : streams) streams_[s].pausedFrom.reset();
}

void SendQueue::resetSequence(uint16_t stream) {
  Stream& s = streams_[stream];
  s.nextSsn = 0;
  s.nextMid = s.nextUnorderedMid = 0;
}

bool SendQueue::eligible(const Stream& s) const {
  return !s.queue.empty() && (!s.pausedFrom || s.queue.front()->order < *s.pausedFrom);
}

std::optional<uint16_t> SendQueue::pick(bool idata) const {
  if (!idata && current_) return current_;  // DATA: finish the message first (§6.9)
  std::optional<uint16_t> best;
  const Stream* bs = nullptr;
  std::optional<uint16_t> wrap;  // round robin: the first stream, when none follows the last one
  for (const auto& [id, s] : streams_) {
    if (!eligible(s)) continue;
    switch (scheduler_) {
      case Scheduler::Fcfs:
        if (!bs || s.queue.front()->order < bs->queue.front()->order) best = id, bs = &s;
        break;
      case Scheduler::RoundRobin:
        if (!wrap) wrap = id;
        if (!best && id > lastStream_) best = id;
        break;
      case Scheduler::WeightedFairQueue:  // RFC 8260 §3.6: the smallest virtual finish time
        if (!bs || s.finish < bs->finish) best = id, bs = &s;
        break;
    }
  }
  return best ? best : wrap;
}

std::optional<size_t> SendQueue::peekSize(size_t maxPayload, bool idata) const {
  if (maxPayload == 0) return std::nullopt;
  const auto id = pick(idata);
  if (!id) return std::nullopt;
  const OutMessage& m = *streams_.at(*id).queue.front();
  return std::min(maxPayload, m.data.size() - m.cut);
}

std::optional<Fragment> SendQueue::next(size_t maxPayload, bool idata) {
  if (maxPayload == 0) return std::nullopt;
  const auto id = pick(idata);
  if (!id) return std::nullopt;
  Stream& s = streams_.at(*id);
  const std::shared_ptr<OutMessage> m = s.queue.front();
  if (m->cut == 0) {  // §6.5 / RFC 8260 §2.1: sequence numbers per stream, taken by the first fragment
    if (idata) {
      uint32_t& mid = m->unordered ? s.nextUnorderedMid : s.nextMid;
      m->seq = mid;
      mid = utils::wrappingAdd(mid, 1u);
    } else if (!m->unordered) {
      m->seq = s.nextSsn;
      s.nextSsn = utils::wrappingAdd(s.nextSsn, uint16_t{1});
    }
  }
  Fragment f{m, m->cut, std::min(maxPayload, m->data.size() - m->cut), m->cut == 0, false, m->fsn};
  m->cut += f.length;
  m->fsn = utils::wrappingAdd(m->fsn, 1u);
  f.ending = m->cut == m->data.size();
  s.buffered -= f.length;
  total_ -= f.length;
  // WFQ: bytes over weight; 2^16 scales priorities 1..65535 without losing precision.
  s.finish += (uint64_t{f.length} << 16) / s.priority;
  virtualTime_ = s.finish;
  lastStream_ = *id;
  current_ = f.ending ? std::nullopt : std::optional<uint16_t>(*id);
  if (f.ending) s.queue.pop_front();
  return f;
}

std::vector<std::shared_ptr<const OutMessage>> SendQueue::expire(std::chrono::steady_clock::time_point now) {
  std::vector<std::shared_ptr<const OutMessage>> partlySent;
  for (auto& [id, s] : streams_) {
    for (auto it = s.queue.begin(); it != s.queue.end();) {
      const OutMessage& m = **it;
      if (!m.expiresAt || *m.expiresAt > now) {
        ++it;
        continue;
      }
      if (m.cut > 0) {
        partlySent.push_back(*it);
        ++it;
        continue;
      }
      s.buffered -= m.data.size() - m.cut;
      total_ -= m.data.size() - m.cut;
      if (current_ == id && it == s.queue.begin()) current_.reset();
      it = s.queue.erase(it);
    }
  }
  return partlySent;
}

bool SendQueue::discard(const OutMessage* m) {
  const auto sit = streams_.find(m->stream);
  if (sit == streams_.end()) return false;
  Stream& s = sit->second;
  const auto it = std::ranges::find_if(s.queue, [m](const auto& p) { return p.get() == m; });
  if (it == s.queue.end()) return false;
  s.buffered -= m->data.size() - m->cut;
  total_ -= m->data.size() - m->cut;
  if (current_ == m->stream && it == s.queue.begin()) current_.reset();
  s.queue.erase(it);
  return true;
}

}  // namespace wa::sctp
