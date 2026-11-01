#include "sctp/association.h"

#include <algorithm>
#include <limits>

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

Clock::duration Association::rto() const {
  // ponytail: RTO.Initial until RTT measurements exist (RFC 9260 §6.3.1, SCTP plan Task 5).
  return opt_.rtoInitial;
}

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
  outbox_.push_back({PacketBuilder(opt_.localPort, opt_.remotePort, vtag, opt_.mtu), vtag, bundle});
  outbox_.back().b.addRaw(type, flags, value);  // a chunk larger than the MTU is dropped
}

void Association::sendInitChunk(uint32_t vtag, const InitChunk& c) {
  outbox_.push_back({PacketBuilder(opt_.localPort, opt_.remotePort, vtag, opt_.mtu), vtag, false});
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

void Association::sendShutdown() { sendChunk(peerTag_, ChunkType::Shutdown, 0, be32(peerCumTsn_)); }
void Association::sendShutdownAck() { sendChunk(peerTag_, ChunkType::ShutdownAck, 0, {}); }

void Association::sendAbort(uint32_t vtag, bool tBit, std::span<const CauseTlv> causes) {
  Bytes body;
  for (const CauseTlv& c : causes) appendTlv(body, static_cast<uint16_t>(c.code), c.body);
  sendChunk(vtag, ChunkType::Abort, tBit ? kFlagT : uint8_t{0}, body);
}

size_t Association::pollOutbound(std::span<uint8_t> out, Clock::time_point) noexcept {
  while (!outbox_.empty()) {
    Pending p = std::move(outbox_.front());
    outbox_.pop_front();
    if (p.b.empty()) continue;
    const Bytes packet = p.b.finish();
    if (packet.size() > out.size()) continue;  // caller broke the size contract
    std::copy(packet.begin(), packet.end(), out.begin());
    ++metrics_.txPackets;
    return packet.size();
  }
  return 0;
}

// ------------------------------------------------------------------ user calls

void Association::connect(Clock::time_point now) noexcept {
  if (state_ != State::Closed) return;
  localTag_ = randomNonZero32();
  localInitialTsn_ = randomNonZero32();
  peerTag_ = 0;
  cookiePreservativeMs_ = 0;
  state_ = State::CookieWait;
  sendInit();
  t1_.start(now, rto());
}

Error Association::send(uint16_t, Ppid, std::span<const uint8_t>, const SendOptions&) noexcept {
  return Error::NotEstablished;  // the data path is SCTP plan Task 4
}

Error Association::resetStreams(std::span<const uint16_t>) noexcept { return Error::NotEstablished; }

size_t Association::bufferedAmount(uint16_t) const noexcept { return 0; }

void Association::shutdown(Clock::time_point now) noexcept {
  switch (state_) {
    case State::CookieWait:
    case State::CookieEchoed:
      close();
      notify(cb_.onClosed);
      break;
    case State::Established:
      // §9.2: no outstanding data yet, so SHUTDOWN goes out at once.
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
  cookie_.clear();
}

void Association::fail(std::string_view reason) {
  close();
  notify(cb_.onAborted, Error::Aborted, reason);
}

// ------------------------------------------------------------------ timers

std::optional<Clock::time_point> Association::nextTimeout() const noexcept {
  std::optional<Clock::time_point> next;
  for (const Timer* t : {&t1_, &t2_, &t5_})
    if (t->at && (!next || *t->at < *next)) next = t->at;
  return next;
}

void Association::handleTimeout(Clock::time_point now) noexcept {
  for (Timer* t : {&t1_, &t2_, &t5_})
    if (t->at && *t->at <= now) onTimerExpired(*t, now);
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

  Bytes unrecognized;  // Unrecognized Chunk Type causes (§3.2)
  bool stop = false;
  for (; it != p.chunks().end() && state_ != State::Closed; ++it) {
    const ChunkView c = *it;
    switch (c.type) {
      case ChunkType::InitAck: onInitAck(c, now); break;
      case ChunkType::CookieAck: onCookieAck(); break;
      case ChunkType::Shutdown: onShutdown(now); break;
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
      case ChunkType::HeartbeatAck:
      case ChunkType::Data:
      case ChunkType::IData:
      case ChunkType::Sack:
      case ChunkType::ReConfig:
      case ChunkType::Pad:
      case ChunkType::ForwardTsn:
      case ChunkType::IForwardTsn: break;  // ponytail: data path, RTT, extensions: SCTP plan Tasks 4-6
      default: {
        const UnknownAction a = unknownChunkAction(static_cast<uint8_t>(c.type));
        if (a == UnknownAction::StopAndReport || a == UnknownAction::SkipAndReport) {
          Bytes chunk{static_cast<uint8_t>(c.type), c.flags};
          put16(chunk, static_cast<uint16_t>(4 + c.value.size()));
          chunk.insert(chunk.end(), c.value.begin(), c.value.end());
          appendTlv(unrecognized, static_cast<uint16_t>(Cause::UnrecognizedChunk), chunk);
        }
        if (a == UnknownAction::Stop || a == UnknownAction::StopAndReport) stop = true;
      }
    }
    if (stop) break;
  }
  if (!unrecognized.empty() && state_ != State::Closed) sendChunk(peerTag_, ChunkType::Error, 0, unrecognized);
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
    cs.localInitialTsn = randomNonZero32();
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
    cs.localInitialTsn = randomNonZero32();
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
  peerCumTsn_ = utils::wrappingSub(v->initialTsn, 1u);
  peerExtensions_ = prm.extensions;
  metrics_.peerRwnd = v->aRwnd;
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

void Association::establish(const CookieState& c) {
  localTag_ = c.localTag;
  peerTag_ = c.peerTag;
  localInitialTsn_ = c.localInitialTsn;
  peerCumTsn_ = utils::wrappingSub(c.peerInitialTsn, 1u);
  peerExtensions_ = c.peerExtensions;
  metrics_.peerRwnd = c.peerArwnd;
  metrics_.outboundStreams = c.outStreams;
  metrics_.inboundStreams = c.inStreams;
  t1_.stop();
  t2_.stop();
  t5_.stop();
  cookie_.clear();
  state_ = State::Established;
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
    establish(*cs);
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
    establish(*cs);
    sendChunk(peerTag_, ChunkType::CookieAck, 0, {});
    if (!wasUp) notify(cb_.onConnected);
    return;
  }
  if (localMatch && peerMatch) {  // D: our COOKIE ACK was lost, or the collision's second cookie
    if (!wasUp) establish(*cs);
    sendChunk(peerTag_, ChunkType::CookieAck, 0, {});
    if (!wasUp) notify(cb_.onConnected);
  }
  // C (a late cookie of an earlier INIT ACK) and every other combination: discarded.
}

void Association::onCookieAck() {
  if (state_ != State::CookieEchoed) return;
  t1_.stop();
  cookie_.clear();
  state_ = State::Established;
  notify(cb_.onConnected);
}

void Association::onShutdown(Clock::time_point now) {
  switch (state_) {
    case State::Established:
    case State::ShutdownPending:
    case State::ShutdownSent:  // §9.2: a SHUTDOWN collision
      // No outstanding data yet: SHUTDOWN ACK at once.
      state_ = State::ShutdownAckSent;
      sendShutdownAck();
      t2_.start(now, rto());
      break;
    default: break;
  }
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
