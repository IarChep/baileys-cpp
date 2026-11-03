#pragma once
// A packetdrill-like tester for one Association on virtual time: the test
// plays the peer, injecting chunks and expecting the association's packets
// at given moments. The ETSI TS 102 369 test purposes (tests/sctp/etsi) are
// nplab's packetdrill scripts translated onto it line by line.
//
// It learns the tags as the handshake goes: our tag from our INIT (or from
// the cookie echoed with echoCookie()), the peer's from injected INIT ACK and
// INIT (an INIT on an established association leaves it alone; tests that
// restart set peerTag themselves). Every packet the association sends must
// parse with a valid CRC; an INIT ACK must carry the last INIT's tag, and
// anything else but INIT and T-bit packets the peer's tag.
#include <chrono>
#include <deque>
#include <optional>
#include <string>
#include <vector>

#include "common.h"
#include "sctp/association.h"
#include "sctp/reassembly.h"
#include "utils/wrapping.h"

namespace wa::sctp::test {

using namespace std::chrono_literals;

struct Chunk {
  ChunkType type{};
  uint8_t flags = 0;
  Bytes value;
  [[nodiscard]] ChunkView view() const { return {type, flags, value}; }
};

// TLVs: a parameter or an error cause (same layout), unpadded.
Bytes tlv(uint16_t type, const Bytes& value);
inline Bytes cause(Cause c, const Bytes& body = {}) { return tlv(static_cast<uint16_t>(c), body); }

Chunk init(uint32_t tag, uint16_t os = 1, uint16_t is = 1, uint32_t tsn = 0, const std::vector<Bytes>& params = {},
           uint32_t arwnd = 1500);
Chunk initAck(uint32_t tag, uint16_t os, uint16_t is, uint32_t tsn, const std::vector<Bytes>& params,
              uint32_t arwnd = 1500);
Bytes stateCookie4();  // INIT ACK parameter: a 4-byte STATE_COOKIE as packetdrill sends it
Chunk cookieEcho(const Bytes& cookie);
Chunk cookieAck();
Chunk shutdown(uint32_t cumTsn);
Chunk shutdownAck();
Chunk shutdownComplete(bool t = false);
Chunk abortChunk(bool t = false, const std::vector<Bytes>& causes = {});
Chunk data(uint32_t tsn, uint16_t sid, uint16_t ssn, uint32_t ppid, const Bytes& payload,
           uint8_t flags = kFlagBeginning | kFlagEnding);
Chunk heartbeat(const Bytes& info);
Chunk sack(uint32_t cumTsn, uint32_t arwnd, const std::vector<GapBlock>& gaps = {},
           const std::vector<uint32_t>& dups = {});
Chunk errorChunk(const std::vector<Bytes>& causes);

// The parameters (or error causes) of a TLV list, e.g. an ERROR chunk's value.
std::vector<std::pair<uint16_t, Bytes>> tlvsOf(std::span<const uint8_t> bytes);
inline uint32_t be32(std::span<const uint8_t> b) {
  return b.size() < 4 ? 0 : uint32_t{b[0]} << 24 | uint32_t{b[1]} << 16 | uint32_t{b[2]} << 8 | b[3];
}
// INIT / INIT ACK parameter by type.
std::optional<Bytes> initParam(const Chunk& c, uint16_t type);

struct Sent {
  Clock::time_point at;
  Bytes bytes;
  CommonHeader header;
  std::vector<Chunk> chunks;
  [[nodiscard]] const Chunk& chunk(size_t i = 0) const;  // an empty DATA chunk when absent
};

class PacketScript {
 public:
  explicit PacketScript(const Options& options = {});

  Association& assoc() { return assoc_; }
  [[nodiscard]] Clock::time_point now() const { return now_; }

  void connect();
  void shutdown();
  void inject(const std::vector<Chunk>& chunks, std::optional<uint32_t> vtag = {}, bool badCrc = false);
  void inject(const Chunk& c, std::optional<uint32_t> vtag = {}) { inject(std::vector{c}, vtag); }
  void injectBody(uint32_t vtag, const Bytes& chunkBytes);  // raw chunk area, CRC added
  // Echoes the cookie of our last INIT ACK (and adopts its tag as ours).
  void echoCookie(const std::vector<Chunk>& bundled = {});
  // The next packet we send, `after` from now (± tolerance), first chunk `type`.
  Sent expect(ChunkType type, Clock::duration after = 0ms, Clock::duration tolerance = 1ms);
  void expectNothingFor(Clock::duration d);
  void advance(Clock::duration d);  // fires timers; packets sent meanwhile stay queued for expect()
  void discardSent();               // forgets the packets queued so far

  // The handshakes most ETSI scripts open with (packetdrill's defaults:
  // the peer's tag 2 / initial TSN `peerTsn` / 1 stream each way).
  void establishActive(uint32_t peerTsn = 1);
  void establishPassive(uint32_t peerTsn = 1);

  uint32_t localTag = 0, peerTag = 0;
  uint32_t lastInitTag = 0;  // initiate tag of the last INIT injected
  uint32_t ourInitialTsn = 0;
  // The peer's cumulative TSN ack after `n` of our DATA chunks (packetdrill's
  // cum_tsn values are relative to the TSN in our INIT / INIT ACK).
  [[nodiscard]] uint32_t cumAck(uint32_t n = 0) const {
    return utils::wrappingSub(utils::wrappingAdd(ourInitialTsn, n), 1u);
  }
  Bytes lastCookie;
  uint32_t lastInitAckTag = 0;
  bool connected = false, closed = false;
  int connectedCount = 0;
  std::optional<std::string> aborted;
  std::vector<Message> messages;              // delivered to the user
  std::vector<std::vector<uint16_t>> resets;  // onStreamsReset

 private:
  void pump();
  Options opt_;
  Clock::time_point now_;
  Association assoc_;
  std::deque<Sent> queue_;
};

}  // namespace wa::sctp::test
