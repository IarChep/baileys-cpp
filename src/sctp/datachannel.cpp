#include "sctp/datachannel.h"

#include <algorithm>
#include <vector>

namespace wa::sctp {
namespace {

constexpr uint8_t kDcepAck = 0x02, kDcepOpen = 0x03;  // RFC 8832 §8.2.1
constexpr uint8_t kEmptyPayload[] = {0};              // RFC 8831 §6.6

uint16_t get16(const uint8_t* p) { return static_cast<uint16_t>(p[0] << 8 | p[1]); }
uint32_t get32(const uint8_t* p) { return uint32_t{p[0]} << 24 | uint32_t{p[1]} << 16 | uint32_t{p[2]} << 8 | p[3]; }
void put16(Bytes& b, uint16_t v) {
  b.push_back(static_cast<uint8_t>(v >> 8));
  b.push_back(static_cast<uint8_t>(v));
}
void put32(Bytes& b, uint32_t v) {
  put16(b, static_cast<uint16_t>(v >> 16));
  put16(b, static_cast<uint16_t>(v));
}

bool validType(uint8_t t) { return (t & 0x7f) <= 2; }
bool isUnordered(ChannelType t) { return (static_cast<uint8_t>(t) & 0x80) != 0; }

template <class F, class... A>
void notify(const F& f, A&&... a) {
  if (f) f(std::forward<A>(a)...);
}

}  // namespace

Error DataChannel::send(std::span<const uint8_t> data, bool binary) {
  if (state_ == State::Closing || state_ == State::Closed) return Error::StreamClosed;
  if (state_ == State::Connecting && !openSent_) return Error::NotEstablished;
  SendOptions o;
  o.unordered = state_ == State::Open && isUnordered(init_.type);  // RFC 8832 §6: ordered until the ACK
  switch (static_cast<uint8_t>(init_.type) & 0x7f) {
    case 1: o.maxRetransmits = static_cast<uint16_t>(std::min<uint32_t>(init_.reliability, 65535)); break;
    case 2: o.lifetime = std::chrono::milliseconds(init_.reliability); break;
    default: break;
  }
  if (data.empty()) return mux_.assoc_.send(id_, binary ? Ppid::BinaryEmpty : Ppid::StringEmpty, kEmptyPayload, o);
  return mux_.assoc_.send(id_, binary ? Ppid::Binary : Ppid::String, data, o);
}

void DataChannel::close() {
  if (state_ == State::Closing || state_ == State::Closed) return;
  // Nothing reached the peer yet, or it cannot reset streams: nothing to wait for.
  if ((state_ == State::Connecting && !openSent_) || mux_.assoc_.resetStreams({&id_, 1}) != Error::None) {
    mux_.finish(id_);
    return;
  }
  state_ = State::Closing;
}

size_t DataChannel::bufferedAmount() const noexcept { return mux_.assoc_.bufferedAmount(id_); }

DataChannelMux::DataChannelMux(Association& association, bool dtlsClient)
    : assoc_(association), dtlsClient_(dtlsClient) {
  assoc_.setCallbacks(Callbacks{
      .onConnected = [this] { onAssociationUp(); },
      .onMessage = [this](uint16_t s, Ppid p, std::span<const uint8_t> d) { onMessageIn(s, p, d); },
      .onAborted =
          [this](Error, std::string_view why) {
            closeAll(true);
            notify(onAborted, why);
          },
      .onClosed =
          [this] {
            closeAll(true);
            notify(onClosed);
          },
      .onStreamsReset = [this](std::span<const uint16_t> s) { onStreamsReset(s); },
      .onBufferedAmountLow = [this] { notify(onBufferedAmountLow); },
  });
}

DataChannel* DataChannelMux::open(ChannelInit init) {
  uint16_t id = 0;
  if (init.negotiatedId) {
    id = *init.negotiatedId;
    if (channels_.contains(id)) return nullptr;
  } else {
    uint32_t candidate = dtlsClient_ ? 0 : 1;
    while (channels_.contains(static_cast<uint16_t>(candidate)) && candidate < 65535) candidate += 2;
    if (candidate >= 65535) return nullptr;  // 65535 is reserved (RFC 8831 §6.1)
    id = static_cast<uint16_t>(candidate);
  }
  const auto [it, inserted] =
      channels_.emplace(id, std::unique_ptr<DataChannel>(new DataChannel(*this, id, std::move(init))));
  DataChannel& c = *it->second;
  if (up_) {
    assoc_.setStreamPriority(id, c.init_.priority);
    if (c.init_.negotiatedId) c.state_ = DataChannel::State::Open;
    else sendOpen(c);
  }
  return &c;
}

void DataChannelMux::onAssociationUp() {
  if (up_) closeAll(false);  // a peer restart (RFC 9260 §5.2.4 A): DCEP's state is gone
  up_ = true;
  std::vector<uint16_t> ids;
  for (const auto& [id, c] : channels_) ids.push_back(id);
  for (const uint16_t id : ids) {
    const auto it = channels_.find(id);
    if (it == channels_.end()) continue;  // a callback closed it
    DataChannel& c = *it->second;
    assoc_.setStreamPriority(id, c.init_.priority);
    if (c.state_ != DataChannel::State::Connecting) continue;
    if (c.init_.negotiatedId) setOpen(c);
    else sendOpen(c);
  }
  notify(onConnected);
}

void DataChannelMux::sendOpen(DataChannel& c) {
  // RFC 8832 §5.1.
  Bytes m;
  m.reserve(12 + c.init_.label.size() + c.init_.protocol.size());
  m.push_back(kDcepOpen);
  m.push_back(static_cast<uint8_t>(c.init_.type));
  put16(m, c.init_.priority);
  put32(m, c.init_.reliability);
  put16(m, static_cast<uint16_t>(std::min<size_t>(c.init_.label.size(), 65535)));
  put16(m, static_cast<uint16_t>(std::min<size_t>(c.init_.protocol.size(), 65535)));
  m.insert(m.end(), c.init_.label.begin(),
           c.init_.label.begin() + std::min<std::ptrdiff_t>(std::ssize(c.init_.label), 65535));
  m.insert(m.end(), c.init_.protocol.begin(),
           c.init_.protocol.begin() + std::min<std::ptrdiff_t>(std::ssize(c.init_.protocol), 65535));
  c.openSent_ = assoc_.send(c.id_, Ppid::DcepControl, m) == Error::None;
}

void DataChannelMux::setOpen(DataChannel& c) {
  c.state_ = DataChannel::State::Open;
  notify(c.onOpen);
}

void DataChannelMux::onMessageIn(uint16_t stream, Ppid ppid, std::span<const uint8_t> data) {
  if (ppid == Ppid::DcepControl) {
    onDcep(stream, data);
    return;
  }
  const auto it = channels_.find(stream);
  if (it == channels_.end()) return;  // no such channel: dropped (RFC 8831 §6.5)
  DataChannel& c = *it->second;
  switch (ppid) {
    case Ppid::String: notify(c.onMessage, data, false); break;
    case Ppid::Binary: notify(c.onMessage, data, true); break;
    case Ppid::StringEmpty: notify(c.onMessage, std::span<const uint8_t>(), false); break;
    case Ppid::BinaryEmpty: notify(c.onMessage, std::span<const uint8_t>(), true); break;
    default: break;
  }
}

void DataChannelMux::onDcep(uint16_t stream, std::span<const uint8_t> m) {
  if (m.empty()) return;
  if (m[0] == kDcepAck) {
    const auto it = channels_.find(stream);
    if (it != channels_.end() && it->second->state_ == DataChannel::State::Connecting && it->second->openSent_)
      setOpen(*it->second);
    return;
  }
  if (m[0] != kDcepOpen || m.size() < 12 || !validType(m[1])) return;
  const size_t labelLen = get16(m.data() + 8), protocolLen = get16(m.data() + 10);
  if (m.size() < 12 + labelLen + protocolLen) return;
  // The opener takes the ids of its own DTLS role (§6); a stream in use stays as it is.
  if (((stream & 1) == 0) == dtlsClient_ || channels_.contains(stream)) return;
  const auto text = [&](size_t at, size_t len) {
    return std::string(reinterpret_cast<const char*>(m.data() + at), len);
  };
  ChannelInit init{.label = text(12, labelLen),
                   .protocol = text(12 + labelLen, protocolLen),
                   .type = static_cast<ChannelType>(m[1]),
                   .reliability = get32(m.data() + 4),
                   .priority = get16(m.data() + 2)};
  auto owned = std::unique_ptr<DataChannel>(new DataChannel(*this, stream, std::move(init)));
  DataChannel& c = *owned;
  channels_.emplace(stream, std::move(owned));
  c.state_ = DataChannel::State::Open;
  assoc_.setStreamPriority(stream, c.init_.priority);
  (void)assoc_.send(stream, Ppid::DcepControl, std::span(&kDcepAck, 1));
  notify(onRemoteChannel, c);
}

void DataChannelMux::onStreamsReset(std::span<const uint16_t> streams) {
  std::vector<uint16_t> ids(streams.begin(), streams.end());
  if (ids.empty())  // RFC 6525: all of them
    for (const auto& [id, c] : channels_) ids.push_back(id);
  for (const uint16_t id : ids) {
    const auto it = channels_.find(id);
    if (it == channels_.end()) continue;
    // The peer closed its direction; close ours unless this answers our own close().
    if (it->second->state_ != DataChannel::State::Closing) (void)assoc_.resetStreams({&id, 1});
    finish(id);
  }
}

void DataChannelMux::finish(uint16_t stream) {
  auto node = channels_.extract(stream);
  if (node.empty()) return;
  DataChannel& c = *node.mapped();
  c.state_ = DataChannel::State::Closed;
  closed_.push_back(std::move(node.mapped()));
  notify(c.onClose);
}

void DataChannelMux::closeAll(bool negotiatedToo) {
  if (negotiatedToo) up_ = false;
  std::vector<uint16_t> ids;
  for (const auto& [id, c] : channels_)
    if (negotiatedToo || !c->init_.negotiatedId) ids.push_back(id);
  for (const uint16_t id : ids) finish(id);
}

}  // namespace wa::sctp
