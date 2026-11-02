#pragma once
// The media link to a WhatsApp relay, as whatsapp-rust's native transport and
// WA Web build it: UDP to the relay, DTLS as the client, an SCTP association
// inside it, and the pre-negotiated data channel id 0 ("pre-negotiated",
// unordered, never retransmitted) carrying STUN/RTP/RTCP as binary messages.
//
// Single-threaded: connect, send, recv and the destructor from one thread.
// The stack only moves inside send() and recv(), so a caller that stops
// calling recv() stops acknowledging too.
#include <chrono>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <stop_token>

#include "common.h"
#include "net/sockets.h"
#include "sctp/adapters.h"
#include "voip/dtls.h"

namespace wa::voip {

class RelayChannel final : sctp::PacketLink {
 public:
  // Dials the relay: nullptr when any layer fails, the timeout runs out or `stop` is requested.
  [[nodiscard]] static std::unique_ptr<RelayChannel> connect(const net::sock::Address& relay,
                                                             std::chrono::milliseconds timeout,
                                                             const std::stop_token& stop = {});
  // The relay's half, for loopback tests: DTLS server for `peer` on `udp`
  // (non-blocking, bound; taken over either way).
  [[nodiscard]] static std::unique_ptr<RelayChannel> accept(net::sock::Fd udp, const net::sock::Address& peer,
                                                            std::chrono::milliseconds timeout);
  ~RelayChannel() override;
  RelayChannel(const RelayChannel&) = delete;
  RelayChannel& operator=(const RelayChannel&) = delete;

  // One message, best effort: the channel is unreliable, and a full send
  // buffer or a dead link drops it.
  void send(std::span<const uint8_t> message);
  // The next message, waiting up to `wait`; nullopt when none came (or closed()).
  [[nodiscard]] std::optional<Bytes> recv(std::chrono::milliseconds wait);
  // The relay closed the link (close_notify, ABORT) or it failed.
  [[nodiscard]] bool closed() const noexcept { return closed_; }
  [[nodiscard]] net::sock::Fd fd() const noexcept { return fd_.fd; }

 private:
  RelayChannel(net::sock::Fd udp, const net::sock::Address& peer, DtlsRole role);
  bool open(std::chrono::milliseconds timeout, const std::stop_token& stop);

  bool write(std::span<const uint8_t> packet) override;
  long read(std::span<uint8_t> out, std::chrono::milliseconds wait) override;

  struct OwnedFd {
    net::sock::Fd fd;
    ~OwnedFd() { net::sock::close(fd); }
  } fd_;  // first: outlives dtls_ and its close_notify
  DtlsRole role_;
  DtlsSession dtls_;
  sctp::SctpTransport transport_;
  sctp::DataChannel* channel_ = nullptr;
  std::deque<Bytes> inbox_;
  bool closed_ = false;
};

}  // namespace wa::voip
