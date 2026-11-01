#pragma once
// Received DATA / I-DATA fragments back into user messages (RFC 9260 §6.5,
// §6.6, §6.9; RFC 8260 §2.1), delivered per stream in SSN / MID order, or at
// once when unordered. Serial numbers are unwrapped to 64 bits against the
// last delivered one, so wrap-around never reorders anything.
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <unordered_map>

#include "common.h"
#include "sctp/wire.h"

namespace wa::sctp {

struct Message {
  uint16_t stream = 0;
  uint32_t ppid = 0;
  bool unordered = false;
  Bytes data;
};

class Reassembly {
 public:
  explicit Reassembly(size_t maxMessageSize) : maxMessageSize_(maxMessageSize) {}

  // What one stored fragment or waiting message costs besides its payload
  // (map node, bookkeeping): counted in bytesHeld() so that many tiny chunks
  // cannot hold more memory than the receive window allows.
  static constexpr size_t kEntryOverhead = 64;

  enum class Result : uint8_t { Ok, TooLarge };
  // `tsn64` is the chunk's TSN unwrapped by the caller, > 0 (DATA fragments
  // are ordered by TSN). TooLarge: a message grew past maxMessageSize.
  Result add(const DataChunkView& c, uint64_t tsn64);
  Result add(const IDataChunkView& c);

  // FORWARD-TSN / I-FORWARD-TSN (RFC 3758 §3.6, RFC 8260 §2.3): drop DATA
  // fragments up to the new cumulative TSN, move a stream past an abandoned
  // SSN / MID (delivering what waited behind it).
  void forget(uint64_t cumTsn64);
  void skipSsn(uint16_t stream, uint16_t ssn);
  void skipMid(uint16_t stream, bool unordered, uint32_t mid);
  // Stream reset (RFC 6525 §5.2.2): the stream's next SSN / MID is 0 again.
  void resetStream(uint16_t stream);
  void resetAllStreams();

  // Complete messages, in delivery order.
  [[nodiscard]] bool hasReady() const noexcept { return !ready_.empty(); }
  Message popReady();

  // Fragments + messages waiting for their turn, each with kEntryOverhead.
  [[nodiscard]] size_t bytesHeld() const noexcept { return held_; }
  void clear();

 private:
  struct Fragment {
    uint16_t stream;
    uint32_t seq;  // SSN (DATA) or MID (I-DATA)
    uint32_t ppid;
    bool unordered, beginning, ending;
    Bytes payload;
  };
  struct Stream {
    // Next ordered message to deliver; starting at 2^32 keeps an old serial number below it.
    uint64_t nextSsn = uint64_t{1} << 32, nextMid = uint64_t{1} << 32;
    std::map<uint64_t, Message> waitingSsn, waitingMid;                       // complete, waiting for their turn
    std::map<std::pair<bool, uint32_t>, std::map<uint32_t, Fragment>> idata;  // (unordered, MID) -> FSN -> fragment
  };

  void complete(Message m, uint64_t seq64, bool idata);
  // Moves `next` past `upTo` and delivers the waiting messages it reaches.
  void advance(std::map<uint64_t, Message>& waiting, uint64_t& next, uint64_t upTo);

  size_t maxMessageSize_;
  size_t held_ = 0;
  std::map<uint64_t, Fragment> dataFragments_;  // DATA fragments by unwrapped TSN
  std::unordered_map<uint16_t, Stream> streams_;
  std::deque<Message> ready_;
};

}  // namespace wa::sctp
