#pragma once
// usrsctp as a VirtualNet endpoint: the reference SCTP stack our
// implementation is checked against. usrsctp runs without its own threads
// (usrsctp_init_nothreads) over AF_CONN, its timers advanced from virtual
// time by usrsctp_handle_timers, so a run is as deterministic as usrsctp
// allows (its RTT samples still read the wall clock).
#include <deque>
#include <optional>
#include <vector>

#include "vnet.h"

struct socket;

namespace wa::sctp::test {

class UsrsctpEndpoint final : public Endpoint {
 public:
  enum class Role : uint8_t { Client, Server };
  struct Message {
    uint16_t stream;
    uint32_t ppid;
    Bytes data;
    bool unordered;
  };

  UsrsctpEndpoint(Role role, Clock::time_point start, uint16_t port = 5000);
  ~UsrsctpEndpoint() override;
  UsrsctpEndpoint(const UsrsctpEndpoint&) = delete;
  UsrsctpEndpoint& operator=(const UsrsctpEndpoint&) = delete;

  void connect();  // client: send INIT
  // maxRetransmits: PR-SCTP with the SCTP_PR_SCTP_RTX policy (RFC 7496).
  bool send(uint16_t stream, uint32_t ppid, const Bytes& data, bool unordered = false,
            std::optional<uint16_t> maxRetransmits = std::nullopt);
  bool resetOutgoing(const std::vector<uint16_t>& streams);  // SCTP_RESET_STREAMS
  // Streams the peer reset (SCTP_STREAM_RESET_EVENT, incoming), in order.
  [[nodiscard]] const std::vector<std::vector<uint16_t>>& incomingResets() const { return incomingResets_; }
  [[nodiscard]] bool established() const { return established_; }
  [[nodiscard]] const std::vector<Message>& messages() const { return messages_; }
  // Benchmarks: count what arrives instead of keeping it.
  void countOnly() { countOnly_ = true; }
  [[nodiscard]] uint64_t bytesReceived() const { return bytesReceived_; }
  [[nodiscard]] uint64_t recordsReceived() const { return recordsReceived_; }

  void deliver(std::span<const uint8_t> packet, Clock::time_point now) override;
  [[nodiscard]] std::optional<Clock::time_point> deadline() override;
  void fire(Clock::time_point now) override;
  size_t drain(std::span<uint8_t> out, Clock::time_point now) override;

  // usrsctp callbacks (C linkage trampolines in the .cpp).
  void onOutput(const void* buffer, size_t length);
  void onReceive(const void* data, size_t length, uint16_t stream, uint32_t ppid, int flags, bool unordered);

 private:
  void tick(Clock::time_point now);
  void tryAccept();

  Role role_;
  uint16_t port_;
  void* token_ = nullptr;              // our AF_CONN address in usrsctp
  struct socket* sock_ = nullptr;      // client socket, or the server's listener
  struct socket* accepted_ = nullptr;  // server: the association's socket
  bool established_ = false;
  Clock::time_point lastTick_;
  std::deque<Bytes> outbox_;
  std::vector<Message> messages_;
  bool countOnly_ = false;
  uint64_t bytesReceived_ = 0, recordsReceived_ = 0;
  std::vector<std::vector<uint16_t>> incomingResets_;
};

}  // namespace wa::sctp::test
