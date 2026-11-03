#include "voip/relay.h"

#include <algorithm>

namespace wa::voip {

namespace sock = net::sock;

namespace {

// whatsapp-rust native.rs: webrtc-sctp's defaults are what the relay expects
// (MTU 1191, a 1 MiB window), with 64 KiB messages.
sctp::Options relayOptions() {
  sctp::Options o;
  o.mtu = 1191;
  o.maxMessageSize = 65536;
  return o;
}

}  // namespace

RelayChannel::RelayChannel(sock::Fd udp, const sock::Address& peer, DtlsRole role)
    : fd_{udp}, role_(role), dtls_(udp, peer, role), transport_(*this, relayOptions(), role == DtlsRole::Client) {}

RelayChannel::~RelayChannel() {
  if (channel_ && !closed_) {
    transport_.association().shutdown(sctp::Clock::now());
    (void)transport_.runUntil([] { return true; }, std::chrono::milliseconds(0));  // flush the SHUTDOWN
  }
}  // then dtls_ sends close_notify, and fd_ closes the socket last

std::unique_ptr<RelayChannel> RelayChannel::connect(const sock::Address& relay, std::chrono::milliseconds timeout,
                                                    const std::stop_token& stop) {
  const sock::Fd fd = sock::openUdp(relay.family);
  if (fd < 0) return nullptr;
  std::unique_ptr<RelayChannel> c(new RelayChannel(fd, relay, DtlsRole::Client));
  return c->open(timeout, stop) ? std::move(c) : nullptr;
}

std::unique_ptr<RelayChannel> RelayChannel::accept(sock::Fd udp, const sock::Address& peer,
                                                   std::chrono::milliseconds timeout) {
  std::unique_ptr<RelayChannel> c(new RelayChannel(udp, peer, DtlsRole::Server));
  return c->open(timeout, {}) ? std::move(c) : nullptr;
}

bool RelayChannel::open(std::chrono::milliseconds timeout, const std::stop_token& stop) {
  const auto deadline = sctp::Clock::now() + timeout;
  if (!dtls_.handshake(timeout, stop)) return false;
  // WA Web's media channel: negotiated id 0, ordered=false, maxRetransmits=0.
  channel_ = transport_.mux().open({.label = "pre-negotiated",
                                    .type = sctp::ChannelType::PartialReliableRexmitUnordered,
                                    .reliability = 0,
                                    .negotiatedId = 0});
  if (!channel_) return false;
  channel_->onMessage = [this](std::span<const uint8_t> m, bool) { inbox_.emplace_back(m.begin(), m.end()); };
  channel_->onClose = [this] { closed_ = true; };
  if (role_ == DtlsRole::Client) transport_.connect();
  // in slices, to see a stop request
  for (;;) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - sctp::Clock::now());
    if (transport_.runUntil([this] { return channel_->isOpen(); },
                            std::clamp(left, std::chrono::milliseconds(0), std::chrono::milliseconds(50))))
      return true;
    if (left.count() <= 0 || closed_ || stop.stop_requested()) return false;
  }
}

void RelayChannel::send(std::span<const uint8_t> message) {
  if (closed_ || channel_->send(message) != sctp::Error::None) return;
  if (!transport_.runUntil([] { return true; }, std::chrono::milliseconds(0))) closed_ = true;
}

std::optional<Bytes> RelayChannel::recv(std::chrono::milliseconds wait) {
  // false from runUntil: the wait ran out, or the link died (closed_ is set then).
  if (inbox_.empty() && !closed_) (void)transport_.runUntil([this] { return !inbox_.empty() || closed_; }, wait);
  if (inbox_.empty()) return std::nullopt;
  Bytes m = std::move(inbox_.front());
  inbox_.pop_front();
  return m;
}

bool RelayChannel::write(std::span<const uint8_t> packet) {
  if (dtls_.write(packet) < 0) closed_ = true;
  return !closed_;
}

long RelayChannel::read(std::span<uint8_t> out, std::chrono::milliseconds wait) {
  if (!dtls_.pending()) {
    sock::PollFd p{fd_.fd, sock::kReadable, 0};
    if (sock::poll(&p, 1, static_cast<int>(wait.count())) <= 0) return 0;
  }
  const long n = dtls_.read(out);
  if (n < 0) closed_ = true;
  return n;
}

}  // namespace wa::voip
