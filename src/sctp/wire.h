#pragma once
// SCTP packets on the wire (RFC 9260 §3): zero-copy views over a received
// packet - common header, chunks, parameters, typed DATA / I-DATA / INIT /
// SACK - and a builder that bundles chunks into a packet up to a size limit
// and writes the CRC32C. Views point into the caller's buffer; parse()
// validates every length once, so iterating never reads out of bounds.
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <memory_resource>
#include <optional>
#include <span>
#include <vector>

#include "common.h"

namespace wa::sctp {

enum class ChunkType : uint8_t {
  Data = 0,
  Init = 1,
  InitAck = 2,
  Sack = 3,
  Heartbeat = 4,
  HeartbeatAck = 5,
  Abort = 6,
  Shutdown = 7,
  ShutdownAck = 8,
  Error = 9,
  CookieEcho = 10,
  CookieAck = 11,
  ShutdownComplete = 14,
  IData = 64,
  ReConfig = 130,
  Pad = 132,
  ForwardTsn = 192,
  IForwardTsn = 194,
};

inline constexpr uint16_t kParamHeartbeatInfo = 1, kParamStateCookie = 7, kParamUnrecognized = 8,
                          kParamCookiePreservative = 9, kParamSupportedAddressTypes = 12, kParamOutgoingSsnReset = 13,
                          kParamIncomingSsnReset = 14, kParamSsnTsnReset = 15, kParamReconfigResponse = 16,
                          kParamAddOutgoingStreams = 17, kParamAddIncomingStreams = 18,
                          kParamSupportedExtensions = 0x8008, kParamForwardTsnSupported = 0xc000;

inline constexpr uint16_t kParamIpv4 = 5, kParamIpv6 = 6, kParamHostName = 11;

// Error causes in ERROR and ABORT chunks (RFC 9260 §3.3.10).
enum class Cause : uint16_t {
  InvalidStream = 1,
  MissingMandatoryParameter = 2,
  StaleCookie = 3,
  OutOfResource = 4,
  UnresolvableAddress = 5,
  UnrecognizedChunk = 6,
  InvalidMandatoryParameter = 7,
  UnrecognizedParameters = 8,
  NoUserData = 9,
  CookieWhileShuttingDown = 10,
  RestartWithNewAddresses = 11,
  UserInitiatedAbort = 12,
  ProtocolViolation = 13,
};

// The T bit of ABORT and SHUTDOWN COMPLETE: the verification tag is the one
// the receiver of the packet would put on its own packets (§8.5.1).
inline constexpr uint8_t kFlagT = 0x01;

// DATA / I-DATA flags.
inline constexpr uint8_t kFlagEnding = 0x01, kFlagBeginning = 0x02, kFlagUnordered = 0x04, kFlagImmediate = 0x08;

struct CommonHeader {
  uint16_t srcPort = 0, dstPort = 0;
  uint32_t vtag = 0, checksum = 0;
};

struct ChunkView {
  ChunkType type;
  uint8_t flags;
  std::span<const uint8_t> value;  // after the 4-byte chunk header, without padding
};

struct ParamView {
  uint16_t type;
  std::span<const uint8_t> value;
};

// A forward range over TLVs packed with 4-byte padding (chunks or parameters).
template <class View, size_t HeaderLen>
class TlvRange {
 public:
  class iterator {
   public:
    using value_type = View;
    using difference_type = std::ptrdiff_t;
    iterator() = default;
    explicit iterator(std::span<const uint8_t> rest) : rest_(rest) {}
    View operator*() const;
    iterator& operator++();
    iterator operator++(int) {
      iterator t = *this;
      ++*this;
      return t;
    }
    bool operator==(const iterator& o) const {
      return rest_.data() == o.rest_.data() && rest_.size() == o.rest_.size();
    }

   private:
    std::span<const uint8_t> rest_;
  };
  TlvRange() = default;
  TlvRange(std::span<const uint8_t> bytes, size_t count) : bytes_(bytes), count_(count) {}
  [[nodiscard]] iterator begin() const { return iterator(bytes_); }
  [[nodiscard]] iterator end() const { return iterator(bytes_.subspan(bytes_.size())); }
  [[nodiscard]] size_t size() const { return count_; }
  [[nodiscard]] View operator[](size_t i) const {  // linear
    auto it = begin();
    std::advance(it, static_cast<std::ptrdiff_t>(i));
    return *it;
  }

 private:
  std::span<const uint8_t> bytes_;
  size_t count_ = 0;
};
using ChunkRange = TlvRange<ChunkView, 4>;
using ParamRange = TlvRange<ParamView, 4>;
// Validates a TLV sequence: every length >= 4 and inside `bytes` (the last
// element's padding may be missing). nullopt when malformed.
[[nodiscard]] std::optional<size_t> countTlvs(std::span<const uint8_t> bytes) noexcept;
// The TLVs of `bytes` (parameters, or the error causes of ERROR / ABORT), or
// none when the list is malformed. A TlvRange built by hand must have been
// validated by countTlvs: iterating trusts every length.
[[nodiscard]] inline ParamRange tlvsIn(std::span<const uint8_t> bytes) noexcept {
  const auto n = countTlvs(bytes);
  return n ? ParamRange(bytes, *n) : ParamRange();
}

class PacketView {
 public:
  // nullopt for a packet shorter than the header, a malformed chunk chain
  // or (verifyCrc) a checksum mismatch.
  [[nodiscard]] static std::optional<PacketView> parse(std::span<const uint8_t> packet, bool verifyCrc) noexcept;
  [[nodiscard]] const CommonHeader& header() const noexcept { return header_; }
  [[nodiscard]] const ChunkRange& chunks() const noexcept { return chunks_; }

 private:
  CommonHeader header_;
  ChunkRange chunks_;
};

struct DataChunkView {
  uint32_t tsn;
  uint16_t stream, ssn;
  uint32_t ppid;
  bool unordered, beginning, ending, immediate;
  std::span<const uint8_t> payload;
  [[nodiscard]] static std::optional<DataChunkView> parse(const ChunkView& c) noexcept;
};

struct IDataChunkView {
  uint32_t tsn;
  uint16_t stream;
  uint32_t mid;
  uint32_t ppidOrFsn;  // PPID in the first fragment, FSN in the others
  bool unordered, beginning, ending, immediate;
  std::span<const uint8_t> payload;
  [[nodiscard]] static std::optional<IDataChunkView> parse(const ChunkView& c) noexcept;
};

struct InitChunkView {  // INIT and INIT ACK
  uint32_t initiateTag, aRwnd;
  uint16_t outStreams, inStreams;
  uint32_t initialTsn;
  ParamRange params;
  [[nodiscard]] static std::optional<InitChunkView> parse(const ChunkView& c) noexcept;
};

struct GapBlock {
  uint16_t start, end;  // offsets from the cumulative TSN ack
};

// A range of fixed-size big-endian records.
template <class T, size_t Stride, T (*Decode)(const uint8_t*)>
class RecordRange {
 public:
  class iterator {
   public:
    using value_type = T;
    using difference_type = std::ptrdiff_t;
    iterator() = default;
    explicit iterator(const uint8_t* p) : p_(p) {}
    T operator*() const { return Decode(p_); }
    iterator& operator++() {
      p_ += Stride;
      return *this;
    }
    iterator operator++(int) {
      iterator t = *this;
      p_ += Stride;
      return t;
    }
    bool operator==(const iterator& o) const = default;

   private:
    const uint8_t* p_ = nullptr;
  };
  RecordRange() = default;
  explicit RecordRange(std::span<const uint8_t> bytes) : bytes_(bytes) {}
  [[nodiscard]] iterator begin() const { return iterator(bytes_.data()); }
  [[nodiscard]] iterator end() const { return iterator(bytes_.data() + bytes_.size()); }
  [[nodiscard]] size_t size() const { return bytes_.size() / Stride; }
  [[nodiscard]] T operator[](size_t i) const { return Decode(bytes_.data() + i * Stride); }

 private:
  std::span<const uint8_t> bytes_;
};

GapBlock decodeGap(const uint8_t* p);
uint32_t decodeU32(const uint8_t* p);
using GapRange = RecordRange<GapBlock, 4, decodeGap>;
using TsnRange = RecordRange<uint32_t, 4, decodeU32>;

struct SackChunkView {
  uint32_t cumTsnAck, aRwnd;
  GapRange gaps;
  TsnRange duplicates;
  [[nodiscard]] static std::optional<SackChunkView> parse(const ChunkView& c) noexcept;
};

// What to do with an unrecognised chunk or parameter (RFC 9260 §3.2, §3.2.1):
// the two high bits of its type.
enum class UnknownAction : uint8_t { Stop, StopAndReport, Skip, SkipAndReport };
[[nodiscard]] constexpr UnknownAction unknownChunkAction(uint8_t type) noexcept {
  return static_cast<UnknownAction>(type >> 6);
}
[[nodiscard]] constexpr UnknownAction unknownParamAction(uint16_t type) noexcept {
  return static_cast<UnknownAction>(type >> 14);
}

// ---------------------------------------------------------------- building

struct DataChunk {
  uint32_t tsn = 0;
  uint16_t stream = 0, ssn = 0;
  uint32_t ppid = 0;
  bool unordered = false, beginning = true, ending = true, immediate = false;
  std::span<const uint8_t> payload;
};
struct IDataChunk {
  uint32_t tsn = 0;
  uint16_t stream = 0;
  uint32_t mid = 0, ppidOrFsn = 0;
  bool unordered = false, beginning = true, ending = true, immediate = false;
  std::span<const uint8_t> payload;
};
struct Param {
  uint16_t type;
  Bytes value;
};
struct InitChunk {
  bool ack = false;  // INIT ACK
  uint32_t initiateTag = 0, aRwnd = 0;
  uint16_t outStreams = 0, inStreams = 0;
  uint32_t initialTsn = 0;
  std::vector<Param> params;
};
struct SackChunk {
  uint32_t cumTsnAck = 0, aRwnd = 0;
  std::vector<GapBlock> gaps;
  std::vector<uint32_t> duplicates;
};

// Bundles chunks into one packet of at most `capacity` bytes; add() returns
// false (and adds nothing) when the chunk does not fit.
class PacketBuilder {
 public:
  PacketBuilder(uint16_t srcPort, uint16_t dstPort, uint32_t vtag, size_t capacity = 65535,
                std::pmr::memory_resource* memory = std::pmr::get_default_resource());
  bool addRaw(ChunkType type, uint8_t flags, std::span<const uint8_t> value);
  bool add(const DataChunk& c);
  bool add(const IDataChunk& c);
  bool add(const InitChunk& c);
  bool add(const SackChunk& c);
  [[nodiscard]] size_t size() const noexcept { return buf_.size(); }
  [[nodiscard]] size_t room() const noexcept;  // value bytes a further chunk could still carry
  [[nodiscard]] bool empty() const noexcept { return buf_.size() == 12; }
  // The packet with its CRC32C, in the builder's own buffer / as a copy.
  [[nodiscard]] std::span<const uint8_t> seal();
  [[nodiscard]] Bytes finish();

 private:
  bool begin(ChunkType type, uint8_t flags, size_t valueLen);
  void put8(uint8_t v) { buf_.push_back(v); }
  void put16(uint16_t v);
  void put32(uint32_t v);
  void putBytes(std::span<const uint8_t> b) { buf_.insert(buf_.end(), b.begin(), b.end()); }
  void end();

  std::pmr::vector<uint8_t> buf_;
  size_t capacity_;
  size_t chunkStart_ = 0;
};

}  // namespace wa::sctp
