#pragma once
// WebRTC data channels on an SCTP association: RFC 8831 (one channel per
// stream pair, PPIDs, closing by stream reset) and DCEP, RFC 8832 (OPEN / ACK
// on the wire, unless the channel is negotiated out of band, as WhatsApp's
// relay link is: negotiated id 0, label "pre-negotiated").
//
// The mux takes over the Association's callbacks. Like the Association it has
// no thread of its own and no locks: use it from the thread driving the
// association (see adapters.h). Its callbacks may call back into it.
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "sctp/association.h"

namespace wa::sctp {

enum class ChannelType : uint8_t {
  Reliable = 0x00,
  PartialReliableRexmit = 0x01,
  PartialReliableTimed = 0x02,
  ReliableUnordered = 0x80,
  PartialReliableRexmitUnordered = 0x81,
  PartialReliableTimedUnordered = 0x82
};

struct ChannelInit {
  std::string label, protocol;
  ChannelType type = ChannelType::Reliable;
  uint32_t reliability = 0;              // retransmissions, or lifetime in ms (RFC 8832 §5.1)
  uint16_t priority = 256;               // RFC 8831 §6.4; takes effect under Scheduler::WeightedFairQueue
  std::optional<uint16_t> negotiatedId;  // set: no DCEP, both sides open it themselves
};

class DataChannelMux;

class DataChannel {
 public:
  // An empty message is valid (RFC 8831 §6.6). NotEstablished until the
  // association is up; StreamClosed after close().
  [[nodiscard]] Error send(std::span<const uint8_t> data, bool binary = true);
  void close();  // RFC 8831 §6.7: resets the stream; what was sent before still arrives

  [[nodiscard]] uint16_t id() const noexcept { return id_; }
  [[nodiscard]] const ChannelInit& init() const noexcept { return init_; }
  [[nodiscard]] bool isOpen() const noexcept { return state_ == State::Open; }
  [[nodiscard]] size_t bufferedAmount() const noexcept;

  std::function<void(std::span<const uint8_t>, bool binary)> onMessage;
  std::function<void()> onOpen;  // not called for a channel that is open when open() returns
  std::function<void()> onClose;

 private:
  friend class DataChannelMux;
  enum class State : uint8_t { Connecting, Open, Closing, Closed };
  DataChannel(DataChannelMux& mux, uint16_t id, ChannelInit init) : mux_(mux), id_(id), init_(std::move(init)) {}

  DataChannelMux& mux_;
  uint16_t id_;
  ChannelInit init_;
  State state_ = State::Connecting;
  bool openSent_ = false;
};

class DataChannelMux {
 public:
  // dtlsClient: the DTLS client takes even stream ids, the server odd (RFC 8832 §6).
  DataChannelMux(Association& association, bool dtlsClient);
  DataChannelMux(const DataChannelMux&) = delete;
  DataChannelMux& operator=(const DataChannelMux&) = delete;

  // nullptr when the id is taken, or none is free. The channel stays valid as
  // long as the mux, also after it closes.
  DataChannel* open(ChannelInit init);

  std::function<void(DataChannel&)> onRemoteChannel;  // set its callbacks in here
  std::function<void()> onConnected;
  std::function<void(std::string_view reason)> onAborted;
  std::function<void()> onClosed;
  std::function<void()> onBufferedAmountLow;

  // Whole messages, for fuzzing and tests: what arrived on `stream` with this PPID.
  void onMessageIn(uint16_t stream, Ppid ppid, std::span<const uint8_t> data);

 private:
  friend class DataChannel;
  void onAssociationUp();
  void onStreamsReset(std::span<const uint16_t> streams);
  void onDcep(uint16_t stream, std::span<const uint8_t> m);
  void sendOpen(DataChannel& c);
  void setOpen(DataChannel& c);
  void finish(uint16_t stream);  // Closed, onClose, the id is free again
  void closeAll(bool negotiatedToo);

  Association& assoc_;
  bool dtlsClient_;
  bool up_ = false;
  std::map<uint16_t, std::unique_ptr<DataChannel>> channels_;
  // ponytail: closed channels stay allocated until the mux dies (references stay valid); bounded by opens per call.
  std::deque<std::unique_ptr<DataChannel>> closed_;
};

}  // namespace wa::sctp
