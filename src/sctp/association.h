#pragma once
// One SCTP association (RFC 9260) as a sans-I/O state machine. The caller
// feeds it inbound packets and the time, fires its timer at nextTimeout(),
// and drains outbound packets with pollOutbound(); it owns no socket, thread,
// clock or lock, so it runs over DTLS (RFC 8261), UDP or an in-memory link.
//
// An Association that has not connect()ed acts as the passive side: it
// answers INIT with a stateless INIT ACK + cookie (§5.1.3) and comes up on
// COOKIE ECHO. After the association closes it listens again.
//
// Callbacks run synchronously inside the calls that trigger them and may call
// back into the Association (send, shutdown), but must not destroy it.
#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory_resource>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include "common.h"
#include "sctp/cookie.h"
#include "sctp/options.h"
#include "sctp/reassembly.h"
#include "sctp/retransmit.h"
#include "sctp/rto.h"
#include "sctp/send_queue.h"
#include "sctp/tsn_tracker.h"
#include "sctp/wire.h"

namespace wa::sctp {

using Clock = std::chrono::steady_clock;

enum class Error : uint8_t {
  None,
  WouldBlock,
  MessageTooLarge,
  NotEstablished,
  StreamClosed,
  Aborted,
  InvalidArgument
};
enum class State : uint8_t {
  Closed,
  CookieWait,
  CookieEchoed,
  Established,
  ShutdownPending,
  ShutdownSent,
  ShutdownReceived,
  ShutdownAckSent
};
enum class Ppid : uint32_t { DcepControl = 50, String = 51, Binary = 53, StringEmpty = 56, BinaryEmpty = 57 };

struct SendOptions {
  bool unordered = false;
  std::optional<uint16_t> maxRetransmits;
  std::optional<std::chrono::milliseconds> lifetime;
};

struct Callbacks {
  std::function<void()> onConnected;  // also after a peer restart (§5.2.4 A)
  std::function<void(uint16_t stream, Ppid, std::span<const uint8_t>)> onMessage;
  std::function<void(Error, std::string_view reason)> onAborted;  // by the peer or by a timeout
  std::function<void()> onClosed;                                 // graceful shutdown completed
  std::function<void(std::span<const uint16_t>)> onStreamsReset;
  std::function<void()> onBufferedAmountLow;
};

struct Metrics {
  uint64_t txPackets = 0, rxPackets = 0, retransmissions = 0;
  uint32_t peerRwnd = 0, cwnd = 0, ssthresh = 0;
  size_t flightSize = 0;
  std::chrono::microseconds srtt{}, rto{};
  uint16_t outboundStreams = 0, inboundStreams = 0;  // negotiated (§5.1.1)
};

// Extensions (RFC 9260 §3.3.2 Supported Extensions, RFC 3758) as bits.
enum Extension : uint8_t { kExtReconfig = 1, kExtForwardTsn = 2, kExtIData = 4, kExtIForwardTsn = 8 };

class Association {
 public:
  Association(const Options& options, Callbacks callbacks) noexcept;

  // Replaces the callbacks (a DataChannelMux takes them over).
  void setCallbacks(Callbacks callbacks) noexcept { cb_ = std::move(callbacks); }
  void connect(Clock::time_point now) noexcept;  // active side: send INIT
  void handleInbound(std::span<const uint8_t> packet, Clock::time_point now) noexcept;
  void handleTimeout(Clock::time_point now) noexcept;
  [[nodiscard]] std::optional<Clock::time_point> nextTimeout() const noexcept;
  // Moves the next outbound packet into `out` (size >= Options::mtu); 0 = nothing to send.
  [[nodiscard]] size_t pollOutbound(std::span<uint8_t> out, Clock::time_point now) noexcept;

  [[nodiscard]] Error send(uint16_t stream, Ppid ppid, std::span<const uint8_t> data,
                           const SendOptions& options = {}) noexcept;
  [[nodiscard]] Error resetStreams(std::span<const uint16_t> streams) noexcept;
  void shutdown(Clock::time_point now) noexcept;
  void abort(std::string_view reason, Clock::time_point now) noexcept;

  [[nodiscard]] State state() const noexcept { return state_; }
  // RFC 8260 §3.6 weight under Scheduler::WeightedFairQueue (RFC 8831 §6.4: 128 / 256 / 512 / 1024).
  void setStreamPriority(uint16_t stream, uint16_t priority) noexcept;
  [[nodiscard]] size_t bufferedAmount(uint16_t stream) const noexcept;
  [[nodiscard]] Metrics metrics() const noexcept;

 private:
  struct Timer {
    std::optional<Clock::time_point> at;
    Clock::duration rto{};
    int errors = 0;
    void start(Clock::time_point now, Clock::duration initial) {
      rto = initial;
      errors = 0;
      at = now + rto;
    }
    void stop() { at.reset(); }
  };
  struct CauseTlv {
    Cause code;
    Bytes body;
  };

  struct Pending {  // a packet being built; control chunks bundle into it (§6.10)
    PacketBuilder b;
    uint32_t vtag;
    bool bundle;
  };

  void processChunks(const PacketView& p, Clock::time_point now);
  void handleOutOfTheBlue(const PacketView& p);
  [[nodiscard]] bool tagAcceptable(const PacketView& p) const;
  void onInit(const ChunkView& c, Clock::time_point now);
  void onInitAck(const ChunkView& c, Clock::time_point now);
  void onCookieEcho(const PacketView& p, const ChunkView& c, Clock::time_point now);
  void onCookieAck(Clock::time_point now);
  void onHeartbeatAck(const ChunkView& c, Clock::time_point now);
  void onForwardTsn(const ChunkView& c);
  void onReconfig(const ChunkView& c, Clock::time_point now);
  void sendForwardTsn();
  void dropAbandoned();
  void abandonRest(const std::shared_ptr<const OutMessage>& m);
  void maybeStartReset(Clock::time_point now);
  void sendResetRequest();
  void sendReconfigResponse(uint32_t seq, uint32_t result);
  void onHeartbeatTimer(Clock::time_point now);
  void armHeartbeat(Clock::time_point now);
  void onShutdown(const ChunkView& c, Clock::time_point now);
  // DATA / I-DATA (§6.2); false when it aborted the association.
  bool onData(const ChunkView& c, bool& duplicate);
  void onSack(const ChunkView& c, Clock::time_point now);
  void afterAck(const Retransmitter::SackResult& r, Clock::time_point now);
  void deliver();
  void sendSack();
  void sendSackInto(PacketBuilder& b);
  [[nodiscard]] std::span<const uint8_t> sackValue();  // and resets the SACK bookkeeping
  void startDataPath(uint32_t peerInitialTsn, uint32_t peerRwnd);
  [[nodiscard]] bool dataToSend(Clock::time_point now);
  [[nodiscard]] bool fillData(PacketBuilder& b, Clock::time_point now);
  [[nodiscard]] bool dataPending() const noexcept;
  void onShutdownAck();
  void onShutdownComplete();
  void onAbort(const ChunkView& c);
  void onError(const ChunkView& c, Clock::time_point now);
  void onTimerExpired(Timer& t, Clock::time_point now);

  [[nodiscard]] std::vector<Param> extensionParams() const;
  void sendInit();
  void sendInitChunk(uint32_t vtag, const InitChunk& c);
  void sendCookieEcho(std::span<const uint8_t> unrecognizedParams = {});
  void sendShutdown();
  void sendShutdownAck();
  void sendChunk(uint32_t vtag, ChunkType type, uint8_t flags, std::span<const uint8_t> value);
  void sendAbort(uint32_t vtag, bool tBit, std::span<const CauseTlv> causes);
  void establish(const CookieState& c, Clock::time_point now);
  void close();                        // drops the TCB; the Association listens again
  void fail(std::string_view reason);  // close() + onAborted
  [[nodiscard]] Clock::duration rto() const;

  Options opt_;
  Callbacks cb_;
  // Everything per packet and per message comes from here: after warm-up the data
  // path never reaches the heap. ponytail: memory goes back to the heap only when the
  // association does; peak bounded by maxSendBuffer + aRwnd.
  std::pmr::unsynchronized_pool_resource pool_{
      std::pmr::pool_options{.max_blocks_per_chunk = 8, .largest_required_pool_block = 2 * opt_.maxMessageSize}};
  State state_ = State::Closed;
  uint32_t localTag_ = 0, peerTag_ = 0;
  uint32_t localInitialTsn_ = 0;
  uint8_t peerExtensions_ = 0;
  uint32_t cookiePreservativeMs_ = 0;  // §5.2.6: asked for after a Stale Cookie error
  Bytes cookie_;                       // COOKIE-ECHOED: what to resend
  Timer t1_, t2_, t5_;                 // T1-init/T1-cookie, T2-shutdown, T5-shutdown-guard
  Timer t3_, sackTimer_, hbTimer_;     // T3-rtx, delayed SACK, heartbeat
  Timer reconfigTimer_;                // RFC 6525 §5.1.1: our request unanswered
  Clock::time_point lastNow_{};        // the latest time any call saw (send() has no clock)
  bool prsctp_ = false;                // RFC 3758: both sides support FORWARD-TSN

  // Stream reconfiguration (RFC 6525): request sequence numbers start at the initial TSNs.
  struct ResetRequest {
    uint32_t seq;
    uint32_t lastTsn;
    std::vector<uint16_t> streams;
  };
  uint32_t nextReconfigSeq_ = 0, peerReconfigSeq_ = 0;
  std::optional<ResetRequest> resetInFlight_;
  std::vector<uint16_t> resetsWanted_;  // asked for, waiting for the in-flight one / their messages
  uint32_t lastReconfigResult_ = 0;     // for a retransmitted request already performed
  RtoEstimator rtoEst_{opt_.rtoInitial, opt_.rtoMin, opt_.rtoMax};

  // Data path.
  bool idata_ = false;  // RFC 8260: both sides announced I-DATA
  TsnTracker rx_;
  uint64_t rxCum64_ = 0;  // rx_.cumAck() unwrapped
  Reassembly reasm_{opt_.maxMessageSize, &pool_};
  SendQueue sendq_{&pool_};
  Retransmitter tx_{&pool_};
  Bytes sackValue_;                 // reused: what sackValue() returns
  std::vector<GapBlock> sackGaps_;  // reused
  int packetsSinceSack_ = 0;
  bool dataAcked_ = false;      // a SACK went out since the association came up
  bool fastRtxPacket_ = false;  // §7.2.4: the next packet may exceed cwnd
  int errorCount_ = 0;          // §8.1: consecutive T3 expiries / unanswered heartbeats
  bool sackSinceT3_ = false;    // §6.1: zero-window probes answered by SACKs are not errors
  // Heartbeat in flight (§8.3): its nonce, and whether data went out in the current period.
  std::array<uint8_t, 8> hbNonce_{};
  bool hbOutstanding_ = false, sentDataThisPeriod_ = false;
  // Backpressure: the queue went above the low watermark; tell the user when it is back.
  bool aboveLowWatermark_ = false, lowWatermarkPending_ = false;
  // ponytail: packets are built when queued and copied out; build in place at pollOutbound() when it shows in profiles.
  std::pmr::deque<Pending> outbox_{&pool_};
  Metrics metrics_;
};

}  // namespace wa::sctp
