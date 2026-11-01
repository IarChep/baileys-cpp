#pragma once
// Received DATA / I-DATA fragments back into user messages (RFC 9260 §6.5,
// §6.6, §6.9; RFC 8260 §2.1), delivered per stream in SSN / MID order, or at
// once when unordered. Serial numbers are unwrapped to 64 bits against the
// last delivered one, so wrap-around never reorders anything.
#include <cstdint>
#include <deque>
#include <map>
#include <memory_resource>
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
  explicit Reassembly(size_t maxMessageSize, std::pmr::memory_resource* memory = std::pmr::get_default_resource())
      : maxMessageSize_(maxMessageSize), memory_(memory), dataFragments_(memory), ready_(memory) {}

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

  // A whole message that is next in line, with nothing to deliver before it:
  // true means the sequence moved on and the caller delivers the payload itself,
  // without a copy. Call deliverWaiting() after, for what it released.
  [[nodiscard]] bool inOrderNow(uint16_t stream, bool unordered, uint32_t seq, bool idata);

  // Complete messages, in delivery order.
  [[nodiscard]] bool hasReady() const noexcept { return !ready_.empty(); }
  struct Ready {
    uint16_t stream = 0;
    uint32_t ppid = 0;
    bool unordered = false;
    std::pmr::vector<uint8_t> data;
  };
  Ready popReady();

  // Fragments + messages waiting for their turn, each with kEntryOverhead.
  [[nodiscard]] size_t bytesHeld() const noexcept { return held_; }
  void clear();

 private:
  struct Fragment {
    uint16_t stream;
    uint32_t seq;  // SSN (DATA) or MID (I-DATA)
    uint32_t ppid;
    bool unordered, beginning, ending;
    std::pmr::vector<uint8_t> payload;
  };
  using FragmentMap = std::pmr::map<uint32_t, Fragment>;  // FSN -> fragment
  struct Stream {
    explicit Stream(std::pmr::memory_resource* memory) : waitingSsn(memory), waitingMid(memory), idata(memory) {}
    // Next ordered message to deliver; starting at 2^32 keeps an old serial number below it.
    uint64_t nextSsn = uint64_t{1} << 32, nextMid = uint64_t{1} << 32;
    std::pmr::map<uint64_t, Ready> waitingSsn, waitingMid;        // complete, waiting for their turn
    std::pmr::map<std::pair<bool, uint32_t>, FragmentMap> idata;  // (unordered, MID) -> its fragments
  };
  Stream& stream(uint16_t id) { return streams_.try_emplace(id, memory_).first->second; }
  [[nodiscard]] std::pmr::vector<uint8_t> copy(std::span<const uint8_t> b) const {
    return std::pmr::vector<uint8_t>(b.begin(), b.end(), memory_);
  }

  void complete(Ready m, uint64_t seq64, bool idata);
  // Moves `next` past `upTo` and delivers the waiting messages it reaches.
  void advance(std::pmr::map<uint64_t, Ready>& waiting, uint64_t& next, uint64_t upTo);

  size_t maxMessageSize_;
  std::pmr::memory_resource* memory_;
  size_t held_ = 0;
  std::pmr::map<uint64_t, Fragment> dataFragments_;  // DATA fragments by unwrapped TSN
  std::unordered_map<uint16_t, Stream> streams_;
  std::pmr::deque<Ready> ready_;
};

}  // namespace wa::sctp
