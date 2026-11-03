#pragma once
// DTLS 1.2 over a UDP socket (mbedTLS), the security layer of WhatsApp's relay
// link. As whatsapp-rust's relay transport: a self-signed ECDSA P-256
// certificate made per session, and the peer's never verified - the media keys
// come from the call key, not from DTLS.
#include <chrono>
#include <cstdint>
#include <memory>
#include <span>
#include <stop_token>

#include "net/sockets.h"

namespace wa::voip {

// The relay is always the server; Server exists for loopback tests.
enum class DtlsRole : uint8_t { Client, Server };

class DtlsSession {
 public:
  // `udp` (non-blocking, not owned) talks to `peer` only: datagrams from any
  // other address are dropped.
  DtlsSession(net::sock::Fd udp, const net::sock::Address& peer, DtlsRole role = DtlsRole::Client);
  ~DtlsSession();  // sends close_notify, best effort
  DtlsSession(const DtlsSession&) = delete;
  DtlsSession& operator=(const DtlsSession&) = delete;

  // Runs the handshake, retransmitting flights on mbedTLS's timer. False on
  // failure, timeout or a stop request.
  [[nodiscard]] bool handshake(std::chrono::milliseconds timeout, const std::stop_token& stop = {});
  // One record each, never blocking. > 0: bytes; 0: nothing to read / the
  // datagram could not be sent now (dropped, as UDP would); < 0: the session is
  // over (close_notify, a fatal alert, a socket error).
  long write(std::span<const uint8_t> data);
  [[nodiscard]] long read(std::span<uint8_t> out);
  // Records already received but not read: read() before waiting on the socket.
  [[nodiscard]] bool pending() const noexcept;

 private:
  struct State;
  std::unique_ptr<State> s_;
};

}  // namespace wa::voip
