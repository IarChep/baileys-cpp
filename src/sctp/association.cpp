#include "sctp/association.h"

#include <algorithm>
#include <limits>

#include "sctp/tsn.h"
#include "utils/wrapping.h"

namespace wa::sctp {
namespace {

uint32_t get32(std::span<const uint8_t> b) {
  return uint32_t{b[0]} << 24 | uint32_t{b[1]} << 16 | uint32_t{b[2]} << 8 | b[3];
}
void put16(Bytes& b, uint16_t v) {
  b.push_back(static_cast<uint8_t>(v >> 8));
  b.push_back(static_cast<uint8_t>(v));
}
void put32(Bytes& b, uint32_t v) {
  for (int s = 24; s >= 0; s -= 8) b.push_back(static_cast<uint8_t>(v >> s));
}
Bytes be32(uint32_t v) {
  Bytes b;
  put32(b, v);
  return b;
}
// Appends a TLV (parameter or error cause) to a list, padding the previous one (§3.2.1).
void appendTlv(Bytes& list, uint16_t type, std::span<const uint8_t> value) {
  list.resize((list.size() + 3) & ~size_t{3}, 0);
  put16(list, type);
  put16(list, static_cast<uint16_t>(4 + value.size()));
  list.insert(list.end(), value.begin(), value.end());
}
Bytes tlvOf(const ParamView& p) {
  Bytes b;
  appendTlv(b, p.type, p.value);
  return b;
}

// §3.3.2.1 Supported Extensions: the chunk types we implement.
constexpr uint8_t kSupportedChunkTypes[] = {
    static_cast<uint8_t>(ChunkType::ReConfig), static_cast<uint8_t>(ChunkType::ForwardTsn),
    static_cast<uint8_t>(ChunkType::IData), static_cast<uint8_t>(ChunkType::IForwardTsn)};

uint8_t extensionsFrom(std::span<const uint8_t> chunkTypes) {
  uint8_t ext = 0;
  for (const uint8_t t : chunkTypes) {
    switch (static_cast<ChunkType>(t)) {
      case ChunkType::ReConfig: ext |= kExtReconfig; break;
      case ChunkType::ForwardTsn: ext |= kExtForwardTsn; break;
      case ChunkType::IData: ext |= kExtIData; break;
      case ChunkType::IForwardTsn: ext |= kExtIForwardTsn; break;
      default: break;
    }
  }
  return ext;
}

int64_t micros(Clock::time_point t) {
  return std::chrono::duration_cast<std::chrono::microseconds>(t.time_since_epoch()).count();
}

// The parameters of a received INIT / INIT ACK we act on (§3.3.2, §3.3.3).
struct InitParams {
  std::span<const uint8_t> cookie;
  bool hasCookie = false;
  uint8_t extensions = 0;
  Bytes addresses;                // IPv4/IPv6 Address parameters, as a TLV list
  std::optional<Bytes> hostName;  // a Host Name Address parameter (§5.1.2: we cannot resolve it)
  std::vector<Bytes> unrecognized;
};

InitParams scanParams(const InitChunkView& v) {
  InitParams r;
  for (const ParamView& p : v.params) {
    switch (p.type) {
      case kParamStateCookie:
        r.cookie = p.value;
        r.hasCookie = true;
        break;
      case kParamIpv4:
      case kParamIpv6: appendTlv(r.addresses, p.type, p.value); break;
      case kParamHostName:
        if (!r.hostName) r.hostName = tlvOf(p);
        break;
      case kParamCookiePreservative:
      case kParamSupportedAddressTypes:
      case kParamUnrecognized: break;  // single-homed over one transport: nothing to do with them
      case kParamSupportedExtensions: r.extensions |= extensionsFrom(p.value); break;
      case kParamForwardTsnSupported: r.extensions |= kExtForwardTsn; break;
      default: {
        // §3.2.1: the two high bits of an unrecognized parameter's type.
        const UnknownAction a = unknownParamAction(p.type);
        if (a == UnknownAction::StopAndReport || a == UnknownAction::SkipAndReport) r.unrecognized.push_back(tlvOf(p));
        if (a == UnknownAction::Stop || a == UnknownAction::StopAndReport) return r;
      }
    }
  }
  return r;
}

template <class F, class... A>
void notify(const F& f, A&&... a) {
  if (f) f(std::forward<A>(a)...);
}

}  // namespace

Association::Association(const Options& options, Callbacks callbacks) noexcept
    : opt_(options), cb_(std::move(callbacks)) {}

Clock::duration Association::rto() const { return rtoEst_.rto(); }

// ------------------------------------------------------------------ output

void Association::sendChunk(uint32_t vtag, ChunkType type, uint8_t flags, std::span<const uint8_t> value) {
  // §6.10: INIT, INIT ACK and SHUTDOWN COMPLETE travel alone; ABORT goes alone here too.
  const bool bundle = type != ChunkType::Init && type != ChunkType::InitAck && type != ChunkType::ShutdownComplete &&
                      type != ChunkType::Abort;
  if (bundle && !outbox_.empty() && outbox_.back().bundle && outbox_.back().vtag == vtag &&
      outbox_.back().b.room() >= value.size()) {
    outbox_.back().b.addRaw(type, flags, value);
    return;
  }
  outbox_.push_back({PacketBuilder(opt_.localPort, opt_.remotePort, vtag, opt_.mtu, &pool_), vtag, bundle});
  outbox_.back().b.addRaw(type, flags, value);  // a chunk larger than the MTU is dropped
}

void Association::sendInitChunk(uint32_t vtag, const InitChunk& c) {
  outbox_.push_back({PacketBuilder(opt_.localPort, opt_.remotePort, vtag, opt_.mtu, &pool_), vtag, false});
  outbox_.back().b.add(c);
}

std::vector<Param> Association::extensionParams() const {
  return {{kParamSupportedExtensions, Bytes(std::begin(kSupportedChunkTypes), std::end(kSupportedChunkTypes))},
          {kParamForwardTsnSupported, {}}};
}

void Association::sendInit() {
  InitChunk c{.ack = false,
              .initiateTag = localTag_,
              .aRwnd = opt_.aRwnd,
              .outStreams = opt_.outboundStreams,
              .inStreams = opt_.maxInboundStreams,
              .initialTsn = localInitialTsn_,
              .params = extensionParams()};
  if (cookiePreservativeMs_) c.params.push_back({kParamCookiePreservative, be32(cookiePreservativeMs_)});
  sendInitChunk(0, c);
}

void Association::sendCookieEcho(std::span<const uint8_t> unrecognizedParams) {
  sendChunk(peerTag_, ChunkType::CookieEcho, 0, cookie_);
  if (!unrecognizedParams.empty()) {
    Bytes causes;
    appendTlv(causes, static_cast<uint16_t>(Cause::UnrecognizedParameters), unrecognizedParams);
    sendChunk(peerTag_, ChunkType::Error, 0, causes);
  }
}

void Association::sendShutdown() { sendChunk(peerTag_, ChunkType::Shutdown, 0, be32(rx_.cumAck())); }
void Association::sendShutdownAck() { sendChunk(peerTag_, ChunkType::ShutdownAck, 0, {}); }

void Association::sendAbort(uint32_t vtag, bool tBit, std::span<const CauseTlv> causes) {
  Bytes body;
  for (const CauseTlv& c : causes) appendTlv(body, static_cast<uint16_t>(c.code), c.body);
  sendChunk(vtag, ChunkType::Abort, tBit ? kFlagT : uint8_t{0}, body);
}

size_t Association::pollOutbound(std::span<uint8_t> out, Clock::time_point now) noexcept {
  lastNow_ = now;
  maybeStartReset(now);
  const auto emit = [&](PacketBuilder& b) -> size_t {
    if (b.empty()) return 0;
    const auto packet = b.seal();
    if (packet.size() > out.size()) return 0;  // caller broke the size contract
    std::ranges::copy(packet, out.begin());
    ++metrics_.txPackets;
    return packet.size();
  };
  size_t n = 0;
  while (n == 0 && !outbox_.empty()) {
    n = emit(outbox_.front().b);
    outbox_.pop_front();
  }
  if (n == 0 && dataToSend(now)) {
    PacketBuilder b(opt_.localPort, opt_.remotePort, peerTag_, opt_.mtu, &pool_);
    if (fillData(b, now)) n = emit(b);
  }
  if (n != 0 && lowWatermarkPending_) {
    lowWatermarkPending_ = false;
    notify(cb_.onBufferedAmountLow);
  }
  return n;
}

bool Association::dataPending() const noexcept { return !sendq_.empty() || !tx_.empty(); }

bool Association::dataToSend(Clock::time_point now) {
  if (state_ != State::Established && state_ != State::ShutdownPending && state_ != State::ShutdownReceived)
    return false;
  if (prsctp_) {  // RFC 3758 §3.5: lifetimes end while queued too
    for (const auto& m : sendq_.expire(now)) {
      tx_.abandon(m.get());
      abandonRest(m);
    }
    dropAbandoned();
  }
  return tx_.nextRetransmit() != nullptr || (sendq_.peekSize(opt_.mtu, idata_) && tx_.mayStartNew(1));
}

// One packet of DATA: a delayed SACK rides along, then retransmissions, then
// new fragments as far as cwnd and the peer's window allow (§6.1, §7.2).
bool Association::fillData(PacketBuilder& b, Clock::time_point now) {
  const size_t header = idata_ ? 16 : 12;
  const auto add = [&](uint32_t tsn, const Fragment& f) {
    const OutMessage& m = *f.msg;
    if (idata_)
      return b.add(IDataChunk{tsn, m.stream, m.seq, f.beginning ? m.ppid : f.fsn, m.unordered, f.beginning, f.ending,
                              false, f.payload()});
    return b.add(DataChunk{tsn, m.stream, static_cast<uint16_t>(m.seq), m.ppid, m.unordered, f.beginning, f.ending,
                           false, f.payload()});
  };
  if (sackTimer_.at) sendSackInto(b);
  bool any = false;
  for (InFlight* c; (c = tx_.nextRetransmit()) != nullptr;) {
    if (!fastRtxPacket_ && tx_.flightSize() >= tx_.cwnd()) break;
    if (!add(c->tsn, c->frag)) break;
    tx_.retransmitted(*c, now);
    ++metrics_.retransmissions;
    any = true;
  }
  fastRtxPacket_ = false;
  for (;;) {
    const size_t room = b.room() > header ? b.room() - header : 0;
    const auto size = sendq_.peekSize(room, idata_);
    if (!size || !tx_.mayStartNew(*size)) break;
    // Fragments fill whole packets: a message that does not fit waits for the next one.
    if (any && *size == room && sendq_.peekSize(opt_.mtu, idata_) != size) break;
    const auto f = sendq_.next(room, idata_);
    const uint32_t tsn = tx_.assignTsn();
    add(tsn, *f);
    tx_.sent(InFlight{.tsn = tsn, .frag = *f, .sentAt = now});
    any = true;
  }
  if (any && !t3_.at) t3_.start(now, rto());  // §6.3.2 R1
  if (any) sentDataThisPeriod_ = true;
  if (aboveLowWatermark_ && sendq_.buffered() <= opt_.sendBufferLowWatermark) {
    aboveLowWatermark_ = false;
    lowWatermarkPending_ = true;
  }
  return !b.empty();
}

// ------------------------------------------------------------------ user calls

void Association::connect(Clock::time_point now) noexcept {
  lastNow_ = now;
  if (state_ != State::Closed) return;
  localTag_ = randomNonZero32();
  localInitialTsn_ = opt_.initialTsn.value_or(randomNonZero32());
  peerTag_ = 0;
  cookiePreservativeMs_ = 0;
  state_ = State::CookieWait;
  sendInit();
  t1_.start(now, rto());
}

Error Association::send(uint16_t stream, Ppid ppid, std::span<const uint8_t> data, const SendOptions& o) noexcept {
  if (state_ != State::Established) return Error::NotEstablished;  // §9.2: nothing new once shutting down
  if (data.empty() || stream >= metrics_.outboundStreams) return Error::InvalidArgument;
  if (data.size() > opt_.maxMessageSize) return Error::MessageTooLarge;
  if (sendq_.buffered() + data.size() > opt_.maxSendBuffer) return Error::WouldBlock;
  OutParams m{.stream = stream, .ppid = static_cast<uint32_t>(ppid), .unordered = o.unordered};
  if (prsctp_) {  // without the peer's FORWARD-TSN support everything is reliable (RFC 3758 §3.3)
    m.maxRetransmits = o.maxRetransmits;
    if (o.lifetime) m.expiresAt = lastNow_ + *o.lifetime;
  }
  sendq_.push(m, data);
  if (sendq_.buffered() > opt_.sendBufferLowWatermark) aboveLowWatermark_ = true;
  return Error::None;
}

Metrics Association::metrics() const noexcept {
  Metrics m = metrics_;
  m.cwnd = tx_.cwnd();
  m.ssthresh = tx_.ssthresh();
  m.srtt = rtoEst_.srtt();
  m.rto = rtoEst_.rto();
  m.flightSize = tx_.flightSize();
  m.peerRwnd = tx_.rwnd();
  return m;
}

Error Association::resetStreams(std::span<const uint16_t> streams) noexcept {
  if (state_ != State::Established) return Error::NotEstablished;
  if (!(peerExtensions_ & kExtReconfig)) return Error::InvalidArgument;  // the peer cannot do it
  for (uint16_t s : streams)
    if (s >= metrics_.outboundStreams) return Error::InvalidArgument;
  // §5.1.2: what is queued now still goes first; anything sent from here on waits
  // for the reset, and the request leaves once the rest is out (maybeStartReset).
  for (uint16_t s : streams)
    if (std::ranges::find(resetsWanted_, s) == resetsWanted_.end()) resetsWanted_.push_back(s);
  sendq_.pause(streams);
  return Error::None;
}

void Association::setStreamPriority(uint16_t stream, uint16_t priority) noexcept {
  sendq_.setPriority(stream, priority);
}

void Association::maybeStartReset(Clock::time_point now) {
  if (resetInFlight_ || resetsWanted_.empty() || state_ != State::Established) return;
  // Only once nothing of these streams is in flight: a FORWARD-TSN could otherwise repeat
  // an old SSN / MID after the peer reset the stream, and it would skip the new message.
  for (uint16_t s : resetsWanted_)
    if (!sendq_.drained(s) || tx_.hasInFlight(s)) return;
  resetInFlight_ =
      ResetRequest{nextReconfigSeq_, tsnNext(tx_.nextTsn(), 0xffffffffu), std::exchange(resetsWanted_, {})};
  nextReconfigSeq_ = tsnNext(nextReconfigSeq_);
  sendResetRequest();
  reconfigTimer_.start(now, rto());
}

void Association::sendResetRequest() {
  // §4.1 Outgoing SSN Reset Request: request seq, response seq, our last assigned TSN, streams.
  Bytes v;
  put32(v, resetInFlight_->seq);
  put32(v, tsnNext(peerReconfigSeq_, 0xffffffffu));
  put32(v, resetInFlight_->lastTsn);
  for (uint16_t s : resetInFlight_->streams) put16(v, s);
  Bytes param;
  appendTlv(param, kParamOutgoingSsnReset, v);
  sendChunk(peerTag_, ChunkType::ReConfig, 0, param);
}

void Association::sendReconfigResponse(uint32_t seq, uint32_t result) {
  Bytes v;
  put32(v, seq);
  put32(v, result);
  Bytes param;
  appendTlv(param, kParamReconfigResponse, v);
  sendChunk(peerTag_, ChunkType::ReConfig, 0, param);
}

void Association::onReconfig(const ChunkView& c, Clock::time_point now) {
  if (state_ != State::Established && state_ != State::ShutdownPending && state_ != State::ShutdownSent &&
      state_ != State::ShutdownReceived)
    return;
  enum : uint32_t { kNothingToDo = 0, kPerformed = 1, kDenied = 2, kBadSequence = 5, kInProgress = 6 };
  for (const ParamView& p : tlvsIn(c.value)) {
    if (p.value.size() < 8 && p.type != kParamIncomingSsnReset) continue;
    if (p.value.size() < 4) continue;
    const uint32_t seq = get32(p.value);
    if (p.type == kParamReconfigResponse) {
      if (!resetInFlight_ || seq != resetInFlight_->seq) continue;
      const uint32_t result = get32(p.value.subspan(4));
      if (result == kInProgress) {  // §5.2.7: ask again later
        reconfigTimer_.start(now, rto());
        continue;
      }
      if (result == kPerformed || result == kNothingToDo)
        for (uint16_t s : resetInFlight_->streams) sendq_.resetSequence(s);
      // Not the ones asked for again meanwhile: their data must wait for that reset too.
      for (const uint16_t s : resetInFlight_->streams)
        if (std::ranges::find(resetsWanted_, s) == resetsWanted_.end()) sendq_.resume({&s, 1});
      resetInFlight_.reset();
      reconfigTimer_.stop();
      continue;
    }
    // A request: §5.2.1 sequence numbers.
    if (seq == tsnNext(peerReconfigSeq_, 0xffffffffu)) {  // the last one again: same answer
      sendReconfigResponse(seq, lastReconfigResult_);
      continue;
    }
    if (seq != peerReconfigSeq_) {
      sendReconfigResponse(seq, kBadSequence);
      continue;
    }
    if (p.type != kParamOutgoingSsnReset || p.value.size() < 12) {  // incoming / SSN-TSN / add streams
      lastReconfigResult_ = kDenied;
      peerReconfigSeq_ = tsnNext(peerReconfigSeq_);
      sendReconfigResponse(seq, kDenied);
      continue;
    }
    // §5.2.2: reset once everything up to the sender's last assigned TSN is here.
    if (tsnLess(rx_.cumAck(), get32(p.value.subspan(8)))) {
      sendReconfigResponse(seq, kInProgress);
      continue;
    }
    std::vector<uint16_t> streams;
    for (size_t i = 12; i + 1 < p.value.size(); i += 2)
      streams.push_back(static_cast<uint16_t>(p.value[i] << 8 | p.value[i + 1]));
    if (streams.empty()) reasm_.resetAllStreams();
    else
      for (uint16_t s : streams) reasm_.resetStream(s);
    lastReconfigResult_ = kPerformed;
    peerReconfigSeq_ = tsnNext(peerReconfigSeq_);
    sendReconfigResponse(seq, kPerformed);
    notify(cb_.onStreamsReset, std::span<const uint16_t>(streams));
  }
}

size_t Association::bufferedAmount(uint16_t stream) const noexcept { return sendq_.buffered(stream); }

void Association::shutdown(Clock::time_point now) noexcept {
  switch (state_) {
    case State::CookieWait:
    case State::CookieEchoed:
      close();
      notify(cb_.onClosed);
      break;
    case State::Established:
      // §9.2: SHUTDOWN once everything queued has been acknowledged.
      if (dataPending()) {
        state_ = State::ShutdownPending;
        break;
      }
      state_ = State::ShutdownSent;
      sendShutdown();
      t2_.start(now, rto());
      t5_.start(now, 5 * opt_.rtoMax);
      break;
    default: break;
  }
}

void Association::abort(std::string_view reason, Clock::time_point) noexcept {
  if (state_ == State::Closed) return;
  const Bytes why(reason.begin(), reason.end());
  const CauseTlv cause{Cause::UserInitiatedAbort, why};
  // In COOKIE-WAIT the peer's tag is unknown: reflect ours (§8.5.1).
  if (state_ == State::CookieWait) sendAbort(localTag_, true, {&cause, 1});
  else sendAbort(peerTag_, false, {&cause, 1});
  close();
}

void Association::close() {
  state_ = State::Closed;
  t1_.stop();
  t2_.stop();
  t5_.stop();
  t3_.stop();
  sackTimer_.stop();
  hbTimer_.stop();
  reconfigTimer_.stop();
  cookie_.clear();
  sendq_.clear();
  tx_.reset(0, 0, opt_.mtu);
  reasm_.clear();
}

void Association::fail(std::string_view reason) {
  close();
  notify(cb_.onAborted, Error::Aborted, reason);
}

// ------------------------------------------------------------------ timers

std::optional<Clock::time_point> Association::nextTimeout() const noexcept {
  std::optional<Clock::time_point> next;
  for (const Timer* t : {&t1_, &t2_, &t5_, &t3_, &sackTimer_, &hbTimer_, &reconfigTimer_})
    if (t->at && (!next || *t->at < *next)) next = t->at;
  return next;
}

void Association::handleTimeout(Clock::time_point now) noexcept {
  lastNow_ = now;
  for (Timer* t : {&t1_, &t2_, &t5_})
    if (t->at && *t->at <= now) onTimerExpired(*t, now);
  if (sackTimer_.at && *sackTimer_.at <= now) sendSack();
  if (t3_.at && *t3_.at <= now) {
    // §6.3.3 E1-E3, §8.1: the association error counter - except for zero-window
    // probes the peer keeps answering with SACKs (§6.1).
    if (!(tx_.peerRwnd() == 0 && sackSinceT3_) && ++errorCount_ > opt_.maxRetransmissions) {
      sendAbort(peerTag_, false, {});
      fail("peer unreachable: retransmission limit");
      return;
    }
    sackSinceT3_ = false;
    tx_.onT3Expired(now);
    dropAbandoned();
    sendForwardTsn();
    rtoEst_.backoff();
    t3_.at = now + rto();
  }
  if (hbTimer_.at && *hbTimer_.at <= now) onHeartbeatTimer(now);
  if (reconfigTimer_.at && *reconfigTimer_.at <= now && resetInFlight_) {  // RFC 6525 §5.1.1
    if (++errorCount_ > opt_.maxRetransmissions) {
      sendAbort(peerTag_, false, {});
      fail("peer unreachable: stream reset unanswered");
      return;
    }
    sendResetRequest();
    reconfigTimer_.at = now + rto();
  }
}

void Association::armHeartbeat(Clock::time_point now) {
  if (opt_.heartbeatInterval.count() <= 0) return;
  // §8.3: HB.interval + RTO, the RTO part jittered by +-50 %.
  std::array<uint8_t, 2> r{};
  fillRandom(r);
  const auto jitter = rto() * (r[0] << 8 | r[1]) / 65536 - rto() / 2;
  hbTimer_.at = now + opt_.heartbeatInterval + rto() + jitter;
  sentDataThisPeriod_ = false;
}

void Association::onHeartbeatTimer(Clock::time_point now) {
  if (state_ != State::Established && state_ != State::ShutdownPending && state_ != State::ShutdownReceived) {
    hbTimer_.stop();
    return;
  }
  if (hbOutstanding_ && ++errorCount_ > opt_.maxRetransmissions) {  // §8.3: an unanswered heartbeat
    sendAbort(peerTag_, false, {});
    fail("peer unreachable: heartbeats unanswered");
    return;
  }
  if (!sentDataThisPeriod_ || hbOutstanding_) {  // the path is idle: probe it
    fillRandom(hbNonce_);
    Bytes info;
    put32(info, static_cast<uint32_t>(micros(now) >> 32));
    put32(info, static_cast<uint32_t>(micros(now)));
    info.insert(info.end(), hbNonce_.begin(), hbNonce_.end());
    Bytes param;
    appendTlv(param, kParamHeartbeatInfo, info);
    sendChunk(peerTag_, ChunkType::Heartbeat, 0, param);
    hbOutstanding_ = true;
  }
  armHeartbeat(now);
}

void Association::onHeartbeatAck(const ChunkView& c, Clock::time_point now) {
  // Our Heartbeat Info comes back: 8 bytes of send time, our 8-byte nonce.
  if (!hbOutstanding_ || c.value.size() != 4 + 16 || get32(c.value) >> 16 != kParamHeartbeatInfo) return;
  const auto info = c.value.subspan(4);
  if (!std::equal(hbNonce_.begin(), hbNonce_.end(), info.begin() + 8)) return;
  const int64_t sentUs = static_cast<int64_t>(uint64_t{get32(info)} << 32 | get32(info.subspan(4)));
  hbOutstanding_ = false;
  errorCount_ = 0;
  rtoEst_.sample(std::chrono::microseconds(micros(now) - sentUs));
}

void Association::onTimerExpired(Timer& t, Clock::time_point now) {
  if (&t == &t5_) {  // §9.2 T5-shutdown-guard
    sendAbort(peerTag_, false, {});
    fail("shutdown guard timer expired");
    return;
  }
  const bool init = &t == &t1_;
  if (++t.errors > (init ? opt_.maxInitRetransmissions : opt_.maxRetransmissions)) {
    if (!init) sendAbort(peerTag_, false, {});
    fail(init ? "association setup timed out" : "shutdown timed out");
    return;
  }
  // §6.3.3 E2: back off.
  t.rto = std::min<Clock::duration>(2 * t.rto, opt_.rtoMax);
  t.at = now + t.rto;
  ++metrics_.retransmissions;
  if (init) state_ == State::CookieWait ? sendInit() : sendCookieEcho();
  else state_ == State::ShutdownSent ? sendShutdown() : sendShutdownAck();
}

// ------------------------------------------------------------------ input

void Association::handleInbound(std::span<const uint8_t> packet, Clock::time_point now) noexcept {
  lastNow_ = now;
  const auto p = PacketView::parse(packet, true);
  if (!p || p->chunks().size() == 0) return;
  if (p->header().dstPort != opt_.localPort || p->header().srcPort != opt_.remotePort) return;
  ++metrics_.rxPackets;
  processChunks(*p, now);
}

bool Association::tagAcceptable(const PacketView& p) const {
  const uint32_t vtag = p.header().vtag;
  const ChunkView first = *p.chunks().begin();
  // §8.5.1 B, C: ABORT and SHUTDOWN COMPLETE may reflect the peer's own tag.
  if ((first.type == ChunkType::Abort || first.type == ChunkType::ShutdownComplete) && first.flags & kFlagT)
    return peerTag_ != 0 && vtag == peerTag_;
  return vtag == localTag_;
}

void Association::processChunks(const PacketView& p, Clock::time_point now) {
  const ChunkView first = *p.chunks().begin();
  // §8.5.1 A, §6.10: INIT travels alone with tag 0.
  for (const ChunkView& c : p.chunks()) {
    if (c.type != ChunkType::Init) continue;
    if (p.chunks().size() == 1 && p.header().vtag == 0) onInit(c, now);
    return;
  }
  // §6.10: INIT ACK and SHUTDOWN COMPLETE travel alone too.
  if (p.chunks().size() > 1)
    for (const ChunkView& c : p.chunks())
      if (c.type == ChunkType::InitAck || c.type == ChunkType::ShutdownComplete) return;
  auto it = p.chunks().begin();
  if (first.type == ChunkType::CookieEcho) {
    onCookieEcho(p, first, now);
    if (state_ == State::Closed || p.header().vtag != localTag_) return;
    ++it;
  } else if (state_ == State::Closed || (first.type == ChunkType::ShutdownAck &&
                                         (state_ == State::CookieWait || state_ == State::CookieEchoed))) {  // §8.5.1 E
    handleOutOfTheBlue(p);
    return;
  } else if (!tagAcceptable(p)) {
    return;
  }

  bool stop = false, data = false, duplicate = false;
  for (; it != p.chunks().end() && state_ != State::Closed; ++it) {
    const ChunkView c = *it;
    switch (c.type) {
      case ChunkType::InitAck: onInitAck(c, now); break;
      case ChunkType::CookieAck: onCookieAck(now); break;
      case ChunkType::Shutdown: onShutdown(c, now); break;
      case ChunkType::Data:
      case ChunkType::IData:
        // §9.2: once the peer has asked to shut down, it sends no new DATA.
        if (state_ != State::Established && state_ != State::ShutdownPending && state_ != State::ShutdownSent) break;
        data = true;
        stop = !onData(c, duplicate);
        break;
      case ChunkType::Sack: onSack(c, now); break;
      case ChunkType::ShutdownAck: onShutdownAck(); break;
      case ChunkType::ShutdownComplete: onShutdownComplete(); break;
      case ChunkType::Abort: onAbort(c); break;
      case ChunkType::Heartbeat:  // §8.3: echo the Heartbeat Info back
        if (state_ != State::CookieWait && state_ != State::CookieEchoed)
          sendChunk(peerTag_, ChunkType::HeartbeatAck, 0, c.value);
        break;
      case ChunkType::Error: onError(c, now); break;
      case ChunkType::Init:
      case ChunkType::CookieEcho:  // only valid first in a packet
      case ChunkType::HeartbeatAck: onHeartbeatAck(c, now); break;
      case ChunkType::ReConfig: onReconfig(c, now); break;
      case ChunkType::ForwardTsn:
      case ChunkType::IForwardTsn:
        if (state_ == State::Established || state_ == State::ShutdownPending || state_ == State::ShutdownSent)
          onForwardTsn(c);
        break;
      case ChunkType::Pad: break;
      default: {
        const UnknownAction a = unknownChunkAction(static_cast<uint8_t>(c.type));
        if (a == UnknownAction::StopAndReport || a == UnknownAction::SkipAndReport) {
          Bytes chunk{static_cast<uint8_t>(c.type), c.flags};
          put16(chunk, static_cast<uint16_t>(4 + c.value.size()));
          chunk.insert(chunk.end(), c.value.begin(), c.value.end());
          Bytes cause;
          appendTlv(cause, static_cast<uint16_t>(Cause::UnrecognizedChunk), chunk);
          sendChunk(peerTag_, ChunkType::Error, 0, cause);
        }
        if (a == UnknownAction::Stop || a == UnknownAction::StopAndReport) stop = true;
      }
    }
    if (stop) break;
  }
  if (!data || state_ == State::Closed) return;
  deliver();
  if (state_ == State::Closed) return;
  // §6.2: SACK at least every second packet and within the delayed-ack time;
  // at once for the first DATA, a gap (§6.7) or a duplicate.
  ++packetsSinceSack_;
  if (state_ == State::ShutdownSent) {  // §9.2: every DATA packet gets SHUTDOWN + SACK
    sendShutdown();
    sendSack();
    t2_.start(now, rto());
  } else if (!dataAcked_ || duplicate || rx_.hasGaps() || packetsSinceSack_ >= 2) {
    sendSack();
  } else if (!sackTimer_.at) {
    sackTimer_.at = now + opt_.delayedAckTimeout;
  }
}

void Association::deliver() {
  while (reasm_.hasReady() && state_ != State::Closed) {
    const auto m = reasm_.popReady();
    notify(cb_.onMessage, m.stream, static_cast<Ppid>(m.ppid), std::span<const uint8_t>(m.data));
  }
}

std::span<const uint8_t> Association::sackValue() {
  const size_t held = std::min<size_t>(reasm_.bytesHeld(), opt_.aRwnd);
  const auto dups = rx_.duplicates();
  rx_.gaps((opt_.mtu - 12 - 16) / 4 - dups.size(), sackGaps_);
  Bytes& v = sackValue_;
  v.clear();
  put32(v, rx_.cumAck());
  put32(v, static_cast<uint32_t>(opt_.aRwnd - held));
  put16(v, static_cast<uint16_t>(sackGaps_.size()));
  put16(v, static_cast<uint16_t>(dups.size()));
  for (const GapBlock g : sackGaps_) {
    put16(v, g.start);
    put16(v, g.end);
  }
  for (const uint32_t d : dups) put32(v, d);
  rx_.clearDuplicates();
  packetsSinceSack_ = 0;
  dataAcked_ = true;
  sackTimer_.stop();
  return v;
}

void Association::sendSack() { sendChunk(peerTag_, ChunkType::Sack, 0, sackValue()); }
void Association::sendSackInto(PacketBuilder& b) { b.addRaw(ChunkType::Sack, 0, sackValue()); }

bool Association::onData(const ChunkView& c, bool& duplicate) {
  const auto violation = [&](std::string_view why) {
    const CauseTlv cause{Cause::ProtocolViolation, Bytes(why.begin(), why.end())};
    sendAbort(peerTag_, false, {&cause, 1});
    fail(why);
    return false;
  };
  // RFC 8260 §2.2: I-DATA if and only if both sides announced it.
  if ((c.type == ChunkType::IData) != idata_) return violation("DATA chunk kind not negotiated");
  const auto d = idata_ ? std::optional<DataChunkView>{} : DataChunkView::parse(c);
  const auto i = idata_ ? IDataChunkView::parse(c) : std::optional<IDataChunkView>{};
  if (!d && !i) return violation("truncated DATA chunk");
  const uint32_t tsn = d ? d->tsn : i->tsn;
  const uint16_t stream = d ? d->stream : i->stream;
  const auto payload = d ? d->payload : i->payload;
  if (payload.empty()) {  // §6.2: No User Data
    const CauseTlv cause{Cause::NoUserData, be32(tsn)};
    sendAbort(peerTag_, false, {&cause, 1});
    fail("DATA chunk without user data");
    return false;
  }
  const uint32_t before = rx_.cumAck();
  // §6.2: no room in the receive window - drop it. The next expected TSN may go
  // one MTU over (it is what the held data waits for, and §6.1 A lets the peer
  // probe with it); nothing goes past that, whatever its TSN.
  const size_t limit = opt_.aRwnd + (tsn == tsnNext(before) ? opt_.mtu : 0);
  if (reasm_.bytesHeld() + payload.size() + Reassembly::kEntryOverhead > limit) return true;
  switch (rx_.observe(tsn)) {
    case TsnTracker::Seen::Duplicate: duplicate = true; return true;
    case TsnTracker::Seen::TooFar: return true;
    case TsnTracker::Seen::New: break;
  }
  const uint64_t tsn64 = rxCum64_ + tsnDistance(before, tsn);
  rxCum64_ += tsnDistance(before, rx_.cumAck());
  if (stream >= metrics_.inboundStreams) {  // §3.3.10.1: acknowledged, reported, dropped
    Bytes body;
    put16(body, stream);
    put16(body, 0);
    const CauseTlv cause{Cause::InvalidStream, body};
    Bytes causes;
    appendTlv(causes, static_cast<uint16_t>(cause.code), cause.body);
    sendChunk(peerTag_, ChunkType::Error, 0, causes);
    return true;
  }
  // The usual case: a whole message, next in line. The packet's bytes go straight to the user.
  const bool whole = d ? d->beginning && d->ending : i->beginning && i->ending;
  const bool unordered = d ? d->unordered : i->unordered;
  if (whole && payload.size() <= opt_.maxMessageSize && reasm_.inOrderNow(stream, unordered, d ? d->ssn : i->mid, !d)) {
    notify(cb_.onMessage, stream, static_cast<Ppid>(d ? d->ppid : i->ppidOrFsn), payload);
    return state_ != State::Closed;
  }
  if ((d ? reasm_.add(*d, tsn64) : reasm_.add(*i)) == Reassembly::Result::TooLarge)
    return violation("message larger than the receive limit");
  return true;
}

void Association::onSack(const ChunkView& c, Clock::time_point now) {
  if (state_ != State::Established && state_ != State::ShutdownPending && state_ != State::ShutdownSent &&
      state_ != State::ShutdownReceived)
    return;
  const auto s = SackChunkView::parse(c);
  if (!s) return;
  sackSinceT3_ = true;
  afterAck(tx_.onSack(s->cumTsnAck, s->aRwnd, s->gaps, now), now);
}

// What an acknowledgement (SACK, or a SHUTDOWN's cumulative TSN) changes.
void Association::afterAck(const Retransmitter::SackResult& r, Clock::time_point now) {
  if (r.cumAdvanced) errorCount_ = 0;
  if (r.rtt) rtoEst_.sample(*r.rtt);
  if (r.fastRetransmit) fastRtxPacket_ = true;
  dropAbandoned();
  sendForwardTsn();                               // RFC 3758 §3.5 C3
  if (tx_.empty()) t3_.stop();                    // §6.3.2 R2
  else if (r.cumAdvanced) t3_.start(now, rto());  // R3
  if (dataPending()) return;
  if (state_ == State::ShutdownPending) {
    state_ = State::ShutdownSent;
    sendShutdown();
    t2_.start(now, rto());
    t5_.start(now, 5 * opt_.rtoMax);
  } else if (state_ == State::ShutdownReceived) {
    state_ = State::ShutdownAckSent;
    sendShutdownAck();
    t2_.start(now, rto());
  }
}

void Association::dropAbandoned() {
  for (const auto& m : tx_.takeAbandoned()) abandonRest(m);
}

void Association::abandonRest(const std::shared_ptr<const OutMessage>& m) {
  if (!sendq_.discard(m.get())) return;  // fully cut already
  // The receiver holds the fragments sent so far and its stream waits for this
  // SSN / MID: an end fragment on a fresh TSN, abandoned at once, lets the
  // FORWARD-TSN carry both past it (what dcsctp does too).
  tx_.addAbandoned(tx_.assignTsn(), Fragment{m, m->data.size(), 0, false, true, m->fsn});
}

void Association::sendForwardTsn() {
  if (!prsctp_) return;
  const auto f = tx_.forwardTsn(idata_);
  if (!f) return;
  // RFC 3758 §3.2 FORWARD-TSN: new cumulative TSN, (stream, SSN) pairs; RFC 8260 §2.3
  // I-FORWARD-TSN: (stream, reserved | U, MID) entries.
  Bytes v;
  put32(v, f->newCumTsn);
  for (const auto& s : f->skipped) {
    put16(v, s.stream);
    if (idata_) {
      put16(v, s.unordered ? 1 : 0);
      put32(v, s.seq);
    } else {
      put16(v, static_cast<uint16_t>(s.seq));
    }
  }
  sendChunk(peerTag_, idata_ ? ChunkType::IForwardTsn : ChunkType::ForwardTsn, 0, v);
}

void Association::onForwardTsn(const ChunkView& c) {
  if (c.value.size() < 4) return;
  const bool idataChunk = c.type == ChunkType::IForwardTsn;
  if (idataChunk != idata_) return;  // the kind that does not go with our DATA chunks
  const uint32_t before = rx_.cumAck();
  const uint32_t newCum = get32(c.value);
  if (tsnLess(before, newCum) && tsnDistance(before, newCum) <= TsnTracker::kWindow) {
    rx_.forwardTo(newCum);
    rxCum64_ += tsnDistance(before, rx_.cumAck());
    reasm_.forget(rxCum64_);
    const size_t stride = idataChunk ? 8 : 4;
    for (size_t i = 4; i + stride <= c.value.size(); i += stride) {
      const auto e = c.value.subspan(i);
      const auto stream = static_cast<uint16_t>(e[0] << 8 | e[1]);
      if (idataChunk) reasm_.skipMid(stream, (e[3] & 1) != 0, get32(e.subspan(4)));
      else reasm_.skipSsn(stream, static_cast<uint16_t>(e[2] << 8 | e[3]));
    }
    deliver();
    if (state_ == State::Closed) return;
  }
  sendSack();  // §3.6: acknowledge at once
}

void Association::startDataPath(uint32_t peerInitialTsn, uint32_t peerRwnd) {
  idata_ = (peerExtensions_ & kExtIData) != 0;
  prsctp_ = (peerExtensions_ & (idata_ ? kExtIForwardTsn : kExtForwardTsn)) != 0;
  tx_.setPartialReliability(prsctp_);
  sendq_.setScheduler(opt_.scheduler);
  nextReconfigSeq_ = localInitialTsn_;
  peerReconfigSeq_ = peerInitialTsn;
  lastReconfigResult_ = 0;
  resetInFlight_.reset();
  resetsWanted_.clear();
  reconfigTimer_.stop();
  rx_.reset(tsnNext(peerInitialTsn, 0xffffffffu));
  rxCum64_ = uint64_t{1} << 32;
  reasm_.clear();
  sendq_.clear();
  tx_.reset(localInitialTsn_, peerRwnd, opt_.mtu);
  packetsSinceSack_ = 0;
  dataAcked_ = false;
  fastRtxPacket_ = false;
  errorCount_ = 0;
  sackSinceT3_ = false;
  hbOutstanding_ = false;
  rtoEst_ = RtoEstimator(opt_.rtoInitial, opt_.rtoMin, opt_.rtoMax);
  t3_.stop();
  sackTimer_.stop();
  hbTimer_.stop();
}

void Association::handleOutOfTheBlue(const PacketView& p) {
  // §8.4: what a packet that belongs to no association gets.
  bool shutdownAck = false;
  for (const ChunkView& c : p.chunks()) {
    switch (c.type) {
      case ChunkType::Abort:  // rule 2
      case ChunkType::ShutdownComplete:
      case ChunkType::CookieAck: return;  // rules 6, 7
      case ChunkType::Error:              // rule 7: a Stale Cookie error
        for (const ParamView& cause : tlvsIn(c.value))
          if (cause.type == static_cast<uint16_t>(Cause::StaleCookie)) return;
        break;
      case ChunkType::ShutdownAck: shutdownAck = true; break;
      default: break;
    }
  }
  if (shutdownAck)  // rule 5
    sendChunk(p.header().vtag, ChunkType::ShutdownComplete, kFlagT, {});
  else  // rule 8
    sendAbort(p.header().vtag, true, {});
}

void Association::onInit(const ChunkView& c, Clock::time_point now) {
  const auto v = InitChunkView::parse(c);
  if (!v || v->initiateTag == 0) return;  // §3.3.2: Initiate Tag 0 is discarded silently
  // Our own INIT reflected back: answering it would associate us with ourselves.
  if (v->initiateTag == localTag_ && (state_ == State::CookieWait || state_ == State::CookieEchoed)) return;
  if (v->outStreams == 0 || v->inStreams == 0) {
    const CauseTlv cause{Cause::InvalidMandatoryParameter, {}};
    sendAbort(v->initiateTag, false, {&cause, 1});
    return;
  }
  if (state_ == State::ShutdownAckSent) {  // §9.2: the SHUTDOWN COMPLETE was lost
    sendShutdownAck();
    return;
  }
  const InitParams prm = scanParams(*v);
  if (prm.hostName) {
    const CauseTlv cause{Cause::UnresolvableAddress, *prm.hostName};
    sendAbort(v->initiateTag, false, {&cause, 1});
    return;
  }

  CookieState cs{.createdUs = micros(now),
                 .lifetimeMs = static_cast<uint32_t>(opt_.validCookieLife.count()),
                 .peerTag = v->initiateTag,
                 .peerInitialTsn = v->initialTsn,
                 .peerArwnd = v->aRwnd,
                 .outStreams = std::min(opt_.outboundStreams, v->inStreams),
                 .inStreams = std::min(opt_.maxInboundStreams, v->outStreams),
                 .peerExtensions = prm.extensions};
  if (state_ == State::Closed) {
    cs.localTag = randomNonZero32();
    cs.localInitialTsn = opt_.initialTsn.value_or(randomNonZero32());
  } else if (state_ == State::CookieWait || state_ == State::CookieEchoed) {
    // §5.2.1: the INIT collision is answered with our original parameters.
    cs.localTag = localTag_;
    cs.localInitialTsn = localInitialTsn_;
  } else {
    // §5.2.2: a restart. One that brings addresses the association does not have is refused.
    if (!prm.addresses.empty()) {
      const CauseTlv cause{Cause::RestartWithNewAddresses, prm.addresses};
      sendAbort(v->initiateTag, false, {&cause, 1});
      return;
    }
    cs.localTag = randomNonZero32();
    cs.localInitialTsn = opt_.initialTsn.value_or(randomNonZero32());
    cs.localTieTag = localTag_;
    cs.peerTieTag = peerTag_;
  }

  InitChunk ack{.ack = true,
                .initiateTag = cs.localTag,
                .aRwnd = opt_.aRwnd,
                .outStreams = cs.outStreams,
                .inStreams = opt_.maxInboundStreams,
                .initialTsn = cs.localInitialTsn,
                .params = {{kParamStateCookie, sealCookie(cs)}}};
  for (Param& p : extensionParams()) ack.params.push_back(std::move(p));
  // §3.2.1: each reported parameter in its own Unrecognized Parameter, as many as fit.
  size_t room = opt_.mtu / 2;
  for (const Bytes& u : prm.unrecognized) {
    if (u.size() + 8 > room) break;
    room -= u.size() + 8;
    ack.params.push_back({kParamUnrecognized, u});
  }
  sendInitChunk(v->initiateTag, ack);
}

void Association::onInitAck(const ChunkView& c, Clock::time_point now) {
  if (state_ != State::CookieWait) return;  // §5.2.3
  const auto v = InitChunkView::parse(c);
  if (v && v->initiateTag == localTag_) return;  // our own INIT ACK reflected back
  if (!v) {
    const CauseTlv cause{Cause::ProtocolViolation, {}};
    sendAbort(localTag_, true, {&cause, 1});
    fail("malformed INIT ACK");
    return;
  }
  if (v->initiateTag == 0) {  // §3.3.3
    const CauseTlv cause{Cause::InvalidMandatoryParameter, {}};
    sendAbort(localTag_, true, {&cause, 1});
    fail("INIT ACK with initiate tag 0");
    return;
  }
  const auto abortWith = [&](Cause code, Bytes body, std::string_view why) {
    const CauseTlv cause{code, std::move(body)};
    sendAbort(v->initiateTag, false, {&cause, 1});
    fail(why);
  };
  if (v->outStreams == 0 || v->inStreams == 0)
    return abortWith(Cause::InvalidMandatoryParameter, {}, "INIT ACK without streams");
  const InitParams prm = scanParams(*v);
  if (prm.hostName) return abortWith(Cause::UnresolvableAddress, *prm.hostName, "INIT ACK with a host name address");
  if (!prm.hasCookie)
    return abortWith(Cause::MissingMandatoryParameter, {0, 0, 0, 1, 0, kParamStateCookie}, "INIT ACK without a cookie");

  peerTag_ = v->initiateTag;
  peerExtensions_ = prm.extensions;
  startDataPath(v->initialTsn, v->aRwnd);
  metrics_.outboundStreams = std::min(opt_.outboundStreams, v->inStreams);
  metrics_.inboundStreams = std::min(opt_.maxInboundStreams, v->outStreams);
  cookie_.assign(prm.cookie.begin(), prm.cookie.end());
  Bytes unrecognized;
  for (const Bytes& u : prm.unrecognized) {
    unrecognized.resize((unrecognized.size() + 3) & ~size_t{3}, 0);
    unrecognized.insert(unrecognized.end(), u.begin(), u.end());
  }
  state_ = State::CookieEchoed;
  sendCookieEcho(unrecognized);
  t1_.start(now, rto());
}

void Association::establish(const CookieState& c, Clock::time_point now) {
  localTag_ = c.localTag;
  peerTag_ = c.peerTag;
  localInitialTsn_ = c.localInitialTsn;
  peerExtensions_ = c.peerExtensions;
  startDataPath(c.peerInitialTsn, c.peerArwnd);
  metrics_.outboundStreams = c.outStreams;
  metrics_.inboundStreams = c.inStreams;
  t1_.stop();
  t2_.stop();
  t5_.stop();
  cookie_.clear();
  state_ = State::Established;
  armHeartbeat(now);
}

void Association::onCookieEcho(const PacketView& p, const ChunkView& c, Clock::time_point now) {
  const auto cs = openCookie(c.value);
  if (!cs || p.header().vtag != cs->localTag) return;  // forged, or not ours (§5.1.5)
  const int64_t pastUs = micros(now) - cs->createdUs - int64_t{cs->lifetimeMs} * 1000;
  if (pastUs > 0) {  // §5.1.5 step 3: Stale Cookie, with the staleness in µs
    Bytes cause;
    appendTlv(cause, static_cast<uint16_t>(Cause::StaleCookie),
              be32(static_cast<uint32_t>(std::min<int64_t>(pastUs, std::numeric_limits<uint32_t>::max()))));
    sendChunk(cs->peerTag, ChunkType::Error, 0, cause);
    return;
  }
  const bool wasUp = state_ != State::Closed && state_ != State::CookieWait && state_ != State::CookieEchoed;
  const auto up = [&] {
    establish(*cs, now);
    sendChunk(peerTag_, ChunkType::CookieAck, 0, {});
    notify(cb_.onConnected);
  };
  if (state_ == State::Closed) return up();

  // §5.2.4: which association the cookie belongs to.
  const bool localMatch = cs->localTag == localTag_, peerMatch = cs->peerTag == peerTag_;
  if (!localMatch && !peerMatch && cs->localTieTag != 0 && cs->localTieTag == localTag_ &&
      cs->peerTieTag == peerTag_) {  // A: the peer restarted
    if (state_ == State::ShutdownAckSent) {
      sendShutdownAck();
      Bytes cause;
      appendTlv(cause, static_cast<uint16_t>(Cause::CookieWhileShuttingDown), {});
      sendChunk(peerTag_, ChunkType::Error, 0, cause);
      return;
    }
    return up();
  }
  if (localMatch && !peerMatch) {  // B: setup collision
    establish(*cs, now);
    sendChunk(peerTag_, ChunkType::CookieAck, 0, {});
    if (!wasUp) notify(cb_.onConnected);
    return;
  }
  if (localMatch && peerMatch) {  // D: our COOKIE ACK was lost, or the collision's second cookie
    if (!wasUp) establish(*cs, now);
    sendChunk(peerTag_, ChunkType::CookieAck, 0, {});
    if (!wasUp) notify(cb_.onConnected);
  }
  // C (a late cookie of an earlier INIT ACK) and every other combination: discarded.
}

void Association::onCookieAck(Clock::time_point now) {
  if (state_ != State::CookieEchoed) return;
  t1_.stop();
  cookie_.clear();
  state_ = State::Established;
  armHeartbeat(now);
  notify(cb_.onConnected);
}

void Association::onShutdown(const ChunkView& c, Clock::time_point now) {
  if (state_ != State::Established && state_ != State::ShutdownPending && state_ != State::ShutdownSent &&
      state_ != State::ShutdownReceived)
    return;
  // §9.2: the peer stops sending; its cumulative TSN ack acknowledges our DATA like a SACK.
  const auto ack =
      c.value.size() >= 4 ? tx_.onSack(get32(c.value), std::nullopt, GapRange(), now) : Retransmitter::SackResult{};
  if (state_ == State::ShutdownSent) {  // a SHUTDOWN collision
    state_ = State::ShutdownAckSent;
    sendShutdownAck();
    t2_.start(now, rto());
    return;
  }
  if (state_ != State::ShutdownReceived) state_ = State::ShutdownReceived;
  afterAck(ack, now);  // SHUTDOWN ACK once all our data is acknowledged
}

void Association::onShutdownAck() {
  if (state_ != State::ShutdownSent && state_ != State::ShutdownAckSent) return;
  sendChunk(peerTag_, ChunkType::ShutdownComplete, 0, {});
  close();
  notify(cb_.onClosed);
}

void Association::onShutdownComplete() {
  if (state_ != State::ShutdownAckSent) return;
  close();
  notify(cb_.onClosed);
}

void Association::onAbort(const ChunkView& c) {
  std::string reason = "aborted by the peer";
  for (const ParamView& cause : tlvsIn(c.value)) {
    if (cause.type == static_cast<uint16_t>(Cause::UserInitiatedAbort))
      reason.assign(cause.value.begin(), cause.value.end());
    else reason = "aborted by the peer, cause " + std::to_string(cause.type);
    break;
  }
  fail(reason);
}

void Association::onError(const ChunkView& c, Clock::time_point now) {
  if (state_ != State::CookieEchoed) return;
  for (const ParamView& cause : tlvsIn(c.value)) {
    if (cause.type != static_cast<uint16_t>(Cause::StaleCookie) || cause.value.size() < 4) continue;
    // §5.2.6: start over, asking for twice the staleness as extra cookie life.
    const uint32_t stalenessMs = get32(cause.value) / 1000;
    cookiePreservativeMs_ = std::max<uint32_t>(1, std::min<uint32_t>(stalenessMs, 1u << 30) * 2);
    const int errors = t1_.errors;
    cookie_.clear();
    peerTag_ = 0;
    state_ = State::CookieWait;
    sendInit();
    t1_.start(now, rto());
    t1_.errors = errors + 1;
    return;
  }
}

}  // namespace wa::sctp
