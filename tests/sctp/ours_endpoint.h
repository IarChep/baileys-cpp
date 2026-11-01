#pragma once
// Our Association as a VirtualNet endpoint.
#include <optional>
#include <string>

#include "sctp/association.h"
#include "sctp/reassembly.h"
#include "vnet.h"

namespace wa::sctp::test {

class OursEndpoint final : public Endpoint {
 public:
  explicit OursEndpoint(const Options& options = {})
      : assoc(
            options,
            Callbacks{
                .onConnected = [this] { ++connected; },
                .onMessage =
                    [this](uint16_t stream, Ppid ppid, std::span<const uint8_t> data) {
                      messages.push_back({stream, static_cast<uint32_t>(ppid), false, Bytes(data.begin(), data.end())});
                    },
                .onAborted = [this](Error, std::string_view why) { aborted = std::string(why); },
                .onClosed = [this] { closed = true; },
                .onStreamsReset = [this](std::span<const uint16_t> s) { resets.emplace_back(s.begin(), s.end()); },
                .onBufferedAmountLow = [this] { ++bufferedLow; },
            }) {}

  void deliver(std::span<const uint8_t> packet, Clock::time_point now) override { assoc.handleInbound(packet, now); }
  std::optional<Clock::time_point> deadline() override { return assoc.nextTimeout(); }
  void fire(Clock::time_point now) override { assoc.handleTimeout(now); }
  size_t drain(std::span<uint8_t> out, Clock::time_point now) override { return assoc.pollOutbound(out, now); }

  int connected = 0;
  bool closed = false;
  int bufferedLow = 0;
  std::optional<std::string> aborted;
  std::vector<Message> messages;
  std::vector<std::vector<uint16_t>> resets;
  Association assoc;  // last: its callbacks write the members above
};

}  // namespace wa::sctp::test
