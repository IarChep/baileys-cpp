#pragma once
// Tunables of an SCTP association. Defaults are RFC 9260 §16's, except the
// WebRTC ones (RFC 8831 §6): MTU 1200, 65535 streams each way, and RTO.Min 400 ms
// (dcsctp's): under the RFC's 1 s, but above the peer's 200 ms delayed SACK plus
// an RTT, or every lone message is retransmitted for nothing.
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace wa::sctp {

// Which stream sends next (RFC 8260 §3): first come first served, round robin,
// or weighted fair queueing by per-stream priority (RFC 8831 §6.4 weights).
enum class Scheduler : uint8_t { Fcfs, RoundRobin, WeightedFairQueue };

struct Options {
  uint16_t localPort = 5000, remotePort = 5000;  // RFC 8841 §4: 5000 when SDP says nothing
  size_t mtu = 1200;                             // largest packet we send
  uint16_t outboundStreams = 65535, maxInboundStreams = 65535;
  uint32_t aRwnd = 1024 * 1024;  // advertised receive window
  size_t maxMessageSize = 256 * 1024;
  int maxRetransmissions = 10;     // Association.Max.Retrans
  int maxInitRetransmissions = 8;  // Max.Init.Retransmits
  std::chrono::milliseconds rtoInitial{1000}, rtoMin{400}, rtoMax{60000};
  std::chrono::milliseconds validCookieLife{60000};
  std::chrono::milliseconds delayedAckTimeout{200};    // RFC 9260 §6.2: at most 500 ms
  std::chrono::milliseconds heartbeatInterval{30000};  // HB.interval (§8.3); 0 turns heartbeats off
  size_t maxSendBuffer = 4 * 1024 * 1024;              // send() beyond it: WouldBlock
  size_t sendBufferLowWatermark = 0;                   // onBufferedAmountLow when the queue drains to it
  Scheduler scheduler = Scheduler::RoundRobin;
  std::optional<uint32_t> initialTsn;  // random when unset; set for reproducible tests only
};

}  // namespace wa::sctp
