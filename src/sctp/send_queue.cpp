#include "sctp/send_queue.h"

#include <algorithm>

#include "utils/wrapping.h"

namespace wa::sctp {

void SendQueue::push(OutMessage m) {
  buffered_[m.stream] += m.data.size();
  total_ += m.data.size();
  queue_.push_back(std::make_shared<OutMessage>(std::move(m)));
}

void SendQueue::clear() {
  queue_.clear();
  nextSsn_.clear();
  nextMid_.clear();
  nextUnorderedMid_.clear();
  buffered_.clear();
  total_ = 0;
  lastStream_ = 0xffff;
}

size_t SendQueue::buffered(uint16_t stream) const {
  const auto it = buffered_.find(stream);
  return it == buffered_.end() ? 0 : it->second;
}

size_t SendQueue::pick(bool idata) const {
  if (!idata || queue_.size() == 1) return 0;
  // Round robin over the streams: the oldest message of the first stream after the last one served.
  // ponytail: a linear scan of the queue; per-stream queues if many streams are busy at once.
  size_t best = 0, wrap = 0;
  bool haveBest = false, haveWrap = false;
  for (size_t i = 0; i < queue_.size(); ++i) {
    const uint16_t s = queue_[i]->stream;
    if (s > lastStream_ && (!haveBest || s < queue_[best]->stream)) {
      best = i;
      haveBest = true;
    }
    if (!haveWrap || s < queue_[wrap]->stream) {
      wrap = i;
      haveWrap = true;
    }
  }
  return haveBest ? best : wrap;
}

std::optional<size_t> SendQueue::peekSize(size_t maxPayload, bool idata) const {
  if (queue_.empty() || maxPayload == 0) return std::nullopt;
  const OutMessage& m = *queue_[pick(idata)];
  return std::min(maxPayload, m.data.size() - m.cut);
}

std::optional<Fragment> SendQueue::next(size_t maxPayload, bool idata) {
  if (queue_.empty() || maxPayload == 0) return std::nullopt;
  const size_t i = pick(idata);
  const std::shared_ptr<OutMessage> m = queue_[i];
  if (m->cut == 0) {  // §6.5 / RFC 8260 §2.1: sequence numbers per stream, taken by the first fragment
    if (idata) {
      uint32_t& mid = (m->unordered ? nextUnorderedMid_ : nextMid_)[m->stream];
      m->seq = mid;
      mid = utils::wrappingAdd(mid, 1u);
    } else if (!m->unordered) {
      uint16_t& ssn = nextSsn_[m->stream];
      m->seq = ssn;
      ssn = utils::wrappingAdd(ssn, uint16_t{1});
    }
  }
  Fragment f{m, m->cut, std::min(maxPayload, m->data.size() - m->cut), m->cut == 0, false, m->fsn};
  m->cut += f.length;
  m->fsn = utils::wrappingAdd(m->fsn, 1u);
  f.ending = m->cut == m->data.size();
  buffered_[m->stream] -= f.length;
  total_ -= f.length;
  lastStream_ = m->stream;
  if (f.ending) queue_.erase(queue_.begin() + static_cast<std::ptrdiff_t>(i));
  return f;
}

}  // namespace wa::sctp
