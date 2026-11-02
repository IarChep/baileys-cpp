#include "voip/call.h"

#include <mbedtls/platform_util.h>

#include <algorithm>
#include <atomic>
#include <map>
#include <mutex>

#include "auth/validate_connection.h"
#include "binary/jid.h"
#include "binary/node_utils.h"
#include "crypto/cipher.h"
#include "logger.h"
#include "utils/generics.h"
#include "utils/messages.h"
#include "utils/tc_token.h"
#include "voip/h264.h"
#include "voip/media.h"
#include "voip/rtp.h"
#include "wa_error.h"

namespace wa::voip {

using binary::attrOr;

namespace {

constexpr size_t kMaxRelayProbes = 4;

Bytes blob(std::span<const uint8_t> b) { return Bytes(b.begin(), b.end()); }

void wipe(Bytes& b) {
  mbedtls_platform_zeroize(b.data(), b.size());
  b.clear();
}
void wipe(std::string& s) {
  mbedtls_platform_zeroize(s.data(), s.size());
  s.clear();
}

// 16 random bytes as uppercase hex, WhatsApp's call id shape.
std::string newCallId() {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string id;
  for (uint8_t b : crypto::randomBytes(16)) {
    id += kHex[b >> 4];
    id += kHex[b & 0x0f];
  }
  return id;
}

// WhatsApp's are 32 hex digits; anything else from the wire (a path, a separator) is refused,
// since applications name files and logs after it.
bool validCallId(std::string_view id) {
  return !id.empty() && id.size() <= 64 && std::ranges::all_of(id, [](char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
  });
}

// The device-qualified form wins over a bare JID of the same user (an unqualified
// <accept from> must not undo the relay's election of a companion device).
std::string preferQualifiedPeer(const std::string& current, const std::string& signaled) {
  if (signaled.empty()) return current;
  const auto cur = binary::jidDecode(current), sig = binary::jidDecode(signaled);
  if (cur.user == sig.user && cur.server == sig.server && cur.device != 0 && sig.device == 0) return current;
  return signaled;
}

}  // namespace

class CallEngine : public std::enable_shared_from_this<CallEngine> {
 public:
  CallEngine(std::shared_ptr<CallPort> port, CallClientOptions opts) : port_(std::move(port)), opts_(std::move(opts)) {}

  void install() {
    std::weak_ptr<CallEngine> w = weak_from_this();
    port_->hook(
        [w](const BinaryNode& n) {
          auto e = w.lock();
          return e && e->onCall(n);
        },
        [w](const BinaryNode& n) {
          if (auto e = w.lock()) e->onAck(n);
        });
  }

  // ---- user side ----

  std::shared_ptr<Call> dial(const std::string& target, bool video) {
    if (closed_) throw WaError("voip: call client closed");
    const std::string self = port_->selfLid();
    const std::string peer = resolvePeerLid(target);
    const std::vector<std::string> jids = port_->devices(peer);
    if (jids.empty()) throw WaError("voip: " + peer + " has no devices", 404);

    Bytes callKey = crypto::randomBytes(32);
    OfferParams p;
    p.callId = newCallId();
    p.to = peer;
    p.callCreator = self;
    p.video = video;
    const bool opusOnly = opts_.codecPolicy == AudioCodecPolicy::OpusOnly;
    p.capability = video ? blob(opusOnly ? kCapabilityOpusVideoOffer : kCapabilityVideoOffer)
                         : blob(opusOnly ? kCapabilityOpusOffer : kCapabilityOffer);
    p.privacyToken = port_->privacyToken(peer);
    {
      proto::Message m;
      m.mutable_call()->set_callkey(callKey.data(), callKey.size());
      Bytes plain = utils::encodeWAMessage(m);
      wipe(*m.mutable_call()->mutable_callkey());
      p.deviceKeys = port_->encrypt(jids, plain);
      wipe(plain);
      // a pkmsg offer without our signed identity is dropped by the server
      if (std::ranges::any_of(p.deviceKeys, [](const auto& k) { return k.encType == "pkmsg"; }))
        p.deviceIdentity = port_->deviceIdentity();
    }
    BinaryNode offer = buildOffer(p);
    const std::string stanzaId = port_->newStanzaId();
    offer.attrs["id"] = stanzaId;

    auto call = std::make_shared<Call>(weak_from_this(), p.callId, peer, false, video);
    {
      std::lock_guard<std::mutex> lk(call->mu_);
      call->to_ = peer;
      call->creator_ = self;
      call->selfLid_ = self;
      call->peerLid_ = peer;
      call->callKey_ = std::move(callKey);
      call->codec_ = negotiate(opts_.codecPolicy, CapabilityBit::Unknown);
      call->localVideo_ = call->remoteVideo_ = call->videoSession_ = video;
    }
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (closed_) throw WaError("voip: call client closed");
      calls_.emplace(p.callId, call);
      offers_.emplace(stanzaId, p.callId);  // the server's <ack> echoes the stanza id
    }
    try {
      port_->send(offer);
    } catch (...) {
      finish(p.callId, "send_failed");
      throw;
    }
    return call;
  }

  void setOnIncoming(std::function<void(std::shared_ptr<Call>)> fn) {
    std::lock_guard<std::mutex> lk(mu_);
    onIncoming_ = std::move(fn);
  }

  void answer(Call& c) {
    auto call = find(c.id_);
    if (!call) return;
    bool now = false;
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      if (!c.incoming_ || c.phase_ != CallPhase::Ringing) return;
      c.answered_ = c.acceptPending_ = true;
      now = c.sawMuteV2_;
    }
    advance(c, CallPhase::Connecting);
    if (now) {
      sendAccept(c);
    } else {
      // ponytail: upstream waits for the caller's mute_v2 indefinitely; a fixed fallback is our guess
      port_->schedule(opts_.acceptFallback, [w = weak_from_this(), cw = std::weak_ptr<Call>(call)] {
        auto e = w.lock();
        auto pending = cw.lock();
        if (e && pending) e->sendAccept(*pending);
      });
    }
    maybeStartMedia(call);
  }

  void reject(Call& c) {
    std::string to, creator;
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      if (!c.incoming_ || c.phase_ != CallPhase::Ringing) return;
      to = c.to_;
      creator = c.creator_;
    }
    finish(c.id_, "rejected");
    send(buildReject(c.id_, to, creator));
  }

  void hangup(Call& c, const std::string& reason = "hangup") {
    TerminateParams p;
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      if (c.phase_ == CallPhase::Ended) return;
      p = {c.id_, c.to_, c.creator_, std::nullopt, {}};
    }
    finish(c.id_, reason);
    send(buildTerminate(p));
  }

  // ---- video (port of meowcaller engine.go transitionVideo / setVideoEnabled / onVideoStanza) ----

  void startVideo(Call& c) {
    bool upgrade = false;
    std::function<void()> ask;
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      if (c.phase_ == CallPhase::Ended || c.localVideo_) return;
      upgrade = !c.videoSession_;
      c.localVideo_ = true;
      c.videoGate_ = upgrade;  // an upgrade sends nothing before the peer accepts
      if (!upgrade) c.gateOnKeyframeLocked(ask, true);
    }
    if (upgrade) sendVideoState(c, kVideoUpgradeRequestV2, "H264", 0);
    else sendVideoState(c, kVideoEnabled, "H264", std::nullopt);
    askKeyframe(std::move(ask));
  }

  void stopVideo(Call& c) {
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      if (c.phase_ == CallPhase::Ended || !c.localVideo_) return;
      c.localVideo_ = c.videoGate_ = false;
      c.videoQueue_.clear();
    }
    sendVideoState(c, kVideoStopped, "", 0);
  }

  void acceptVideo(Call& c) {
    bool stopFirst = false;
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      if (c.phase_ == CallPhase::Ended || !c.peerUpgrade_) return;
      c.peerUpgrade_ = false;
      c.videoSession_ = true;
      stopFirst = !c.localVideo_;
    }
    // meowcaller's order: a side that is not sending says so before accepting
    if (stopFirst) sendVideoState(c, kVideoStopped, "", 0);
    sendVideoState(c, kVideoUpgradeAccept, "H264", std::nullopt);
  }

  void rejectVideo(Call& c) {
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      if (c.phase_ == CallPhase::Ended || !c.peerUpgrade_) return;
      c.peerUpgrade_ = false;
    }
    sendVideoState(c, kVideoUpgradeReject, "", std::nullopt);
  }

  void setVideoOrientation(Call& c, int quarterTurns) {
    bool sending = false;
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      if (c.phase_ == CallPhase::Ended || c.orientation_ == quarterTurns) return;
      c.orientation_ = quarterTurns;
      sending = c.localVideo_ && !c.videoGate_;
    }
    if (sending) sendVideoState(c, kVideoEnabled, "", quarterTurns);
  }

  void onVideoStanza(Call& c, const BinaryNode& a) {
    const int state = static_cast<int>(parseUint(attrOr(a, "state")).value_or(0) & 0xff);
    const int orientation = static_cast<int>(parseUint(attrOr(a, "device_orientation")).value_or(0) & 3);
    bool announce = false;
    std::function<void()> ask;
    std::function<void(const VideoState&)> fn;
    VideoState vs;
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      if (c.phase_ == CallPhase::Ended) return;
      switch (state) {
        case kVideoUpgradeRequest:
        case kVideoUpgradeRequestV2: c.peerUpgrade_ = true; break;
        case kVideoEnabled:
          c.remoteVideo_ = c.videoSession_ = true;
          if (c.localVideo_ && c.videoGate_) {  // its "on" answers our request too
            c.videoGate_ = false;
            c.gateOnKeyframeLocked(ask, true);
          }
          break;
        case kVideoDisabled:
        case kVideoStopped: c.remoteVideo_ = false; break;
        case kVideoUpgradeAccept:
          // only an answer to our own request: a peer never turns our camera on (meowcaller did)
          if (!c.localVideo_ || !c.videoGate_) break;
          c.videoSession_ = true;
          c.videoGate_ = false;
          c.gateOnKeyframeLocked(ask, true);
          announce = true;
          break;
        case kVideoUpgradeReject:
        case kVideoUpgradeCancel:
          c.peerUpgrade_ = false;
          if (c.videoGate_) {
            c.localVideo_ = c.videoGate_ = false;
            c.videoQueue_.clear();
          }
          break;
        default: break;
      }
      vs = {c.remoteVideo_, state == kVideoUpgradeRequest || state == kVideoUpgradeRequestV2, orientation, state};
      fn = c.onVideoState_;
    }
    if (announce) sendVideoState(c, kVideoEnabled, "", 0);
    askKeyframe(std::move(ask));
    if (fn) deliver([&] { fn(vs); });
    else if (vs.upgradeRequested) acceptVideo(c);  // nobody to ask: a bot that set up video wants it
  }

  // The encoder's keyframe request, on the stanza thread like every other callback.
  void askKeyframe(std::function<void()> fn) {
    if (!fn || closed_) return;
    port_->schedule(std::chrono::milliseconds(0), [w = weak_from_this(), fn = std::move(fn)] {
      if (auto e = w.lock()) e->deliver(fn);
    });
  }

  void setMuted(Call& c, bool muted) {
    std::string to, creator;
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      if (c.phase_ == CallPhase::Ended || c.muted_ == muted) return;
      c.muted_ = muted;
      to = c.to_;
      creator = c.creator_;
    }
    send(buildMuteV2(c.id_, to, creator, muted));
  }

  // Runs a user callback unless the client is gone; serialised with close().
  template <class F>
  void deliver(F&& f) {
    std::lock_guard<std::recursive_mutex> lk(cbMu_);
    if (!closed_) f();
  }

  // ~CallClient: no callback from here on (recursive: it may run inside one),
  // live calls end with a terminate.
  void close() {
    {
      std::lock_guard<std::recursive_mutex> lk(cbMu_);
      closed_ = true;
    }
    port_->hook({}, {});
    std::map<std::string, std::shared_ptr<Call>> live;
    {
      std::lock_guard<std::mutex> lk(mu_);
      live.swap(calls_);
      offers_.clear();
    }
    for (auto& [id, c] : live) {
      TerminateParams p;
      {
        std::lock_guard<std::mutex> lk(c->mu_);
        p = {c->id_, c->to_, c->creator_, std::nullopt, {}};
      }
      end(*c, "client_closed");  // silent: closed_
      try {
        send(buildTerminate(p));
      } catch (const std::exception& e) {
        log::debug(std::string("voip: terminate on close: ") + e.what());
      }
    }
  }

  // ---- socket side (worker) ----

  // Every <call> stanza; true = acked here.
  bool onCall(const BinaryNode& n) {
    if (closed_) return false;
    const auto& kids = binary::getAllChildren(n);
    if (kids.empty()) return false;
    const BinaryNode& a = kids[0];
    if (a.tag == "video") {
      // a generic ack makes the peer cancel its video upgrade after ~5 s
      auto ack = buildTypedCallAck(n, "video");
      if (!ack) return false;
      port_->send(*ack);
      if (auto c = find(attrOr(a, "call-id")); c && authorized(*c, attrOr(n, "from"))) onVideoStanza(*c, a);
      return true;
    }
    if (a.tag == "offer") {
      onOffer(n, a);
      return false;
    }
    auto c = find(attrOr(a, "call-id"));
    if (!c) return false;
    if (!authorized(*c, attrOr(n, "from"))) {
      log::warn("voip: call " + c->id_ + ": <" + a.tag + "> from " + attrOr(n, "from") + " ignored");
      return false;
    }
    if (a.tag == "preaccept") {
      if (c->incoming_) return false;
      updateCodec(*c, a);
      advance(*c, CallPhase::Ringing);
    } else if (a.tag == "accept") {
      onAccept(c, n, a);
    } else if (a.tag == "relaylatency") {
      onRelay(c, a);
      onRelayLatency(*c, n, a);
    } else if (a.tag == "transport") {
      onRelay(c, a);
    } else if (a.tag == "mute_v2") {
      onMuteV2(*c, a);
    } else if (a.tag == "terminate") {
      finish(c->id_, attrOr(a, "reason", "terminated"));
    } else if (a.tag == "reject") {
      finish(c->id_, "rejected");
    }
    return false;
  }

  // <ack class="call">: the outgoing offer's relay allocation, or the server refusing it.
  void onAck(const BinaryNode& n) {
    if (closed_) return;
    std::shared_ptr<Call> c;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto it = offers_.find(attrOr(n, "id"));
      if (it == offers_.end()) return;
      if (auto ci = calls_.find(it->second); ci != calls_.end()) c = ci->second;
      offers_.erase(it);
    }
    if (!c) return;
    if (const std::string error = attrOr(n, "error"); !error.empty()) {
      finish(c->id_, "server:" + error);
      return;
    }
    onRelay(c, n);
  }

 private:
  void onOffer(const BinaryNode& n, const BinaryNode& a) {
    if (attrOr(a, "type") == "group" || !attrOr(a, "group-jid").empty()) return;  // group calls: not ported
    const std::string callId = attrOr(a, "call-id"), from = attrOr(n, "from");
    // a "call ended" notification (accepted elsewhere, ...) is offer-shaped but not a call
    if (!validCallId(callId) || from.empty() || isEndedOffer(a) || find(callId)) return;
    Bytes callKey;
    try {
      callKey = decryptCallKey(from, a);
    } catch (const std::exception& e) {
      log::warn("voip: offer " + callId + ": call key not decrypted: " + e.what());
      return;
    }
    std::string creator = attrOr(a, "call-creator");
    if (creator.empty()) creator = from;
    // the key came through the sender's Signal session: the caller shown must be that account
    if (!sameUser(creator, from)) {
      log::warn("voip: offer " + callId + ": call-creator " + creator + " is not the sender " + from);
      return;
    }
    const bool video = offerHasVideo(a);
    const AudioCodec codec = negotiate(opts_.codecPolicy, peerCapabilityBit(a, kCapabilityIndexMlow));
    auto relay = findRelay(a);
    const bool electedOk = relay && !relay->peerJid.empty() && sameUser(relay->peerJid, creator);
    auto call = std::make_shared<Call>(weak_from_this(), callId, creator, true, video);
    {
      std::lock_guard<std::mutex> lk(call->mu_);
      call->phase_ = CallPhase::Ringing;
      call->localVideo_ = call->remoteVideo_ = call->videoSession_ = video;
      call->codec_ = codec;
      call->to_ = from;
      call->creator_ = creator;
      call->selfLid_ = port_->selfLid();
      call->peerLid_ = creator;
      call->callKey_ = std::move(callKey);
      if (relay) {
        if (electedOk) call->peerLid_ = relay->peerJid;
        call->relay_ = std::move(*relay);
      }
    }
    std::function<void(std::shared_ptr<Call>)> onIncoming;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (closed_) return;
      calls_.emplace(callId, call);
      onIncoming = onIncoming_;
    }
    // Preaccept right away, before the user decides: it keeps the offer alive and
    // joins the relay election (a declined call has usually been preaccepted too).
    // a video callee preaccepts with the offer blob (whatsapp-rust answer_preaccept_capability)
    const bool mlow = codec == AudioCodec::Mlow;
    send(buildPreaccept(callId, from, creator, port_->newStanzaId(), {"16000"}, video,
                        video ? (mlow ? kCapabilityOffer : kCapabilityOpusOffer)
                              : (mlow ? kCapabilityPreaccept : kCapabilityOpusPreaccept)));
    if (onIncoming) deliver([&] { onIncoming(call); });
  }

  Bytes decryptCallKey(const std::string& from, const BinaryNode& offer) {
    const BinaryNode* enc = binary::getChild(offer, "enc");
    const Bytes* ct = enc ? std::get_if<Bytes>(&enc->content) : nullptr;
    if (!ct) throw WaError("offer without <enc>");
    Bytes padded = port_->decrypt(from, attrOr(*enc, "type"), *ct);
    Bytes plain = utils::unpadRandomMax16(padded);
    wipe(padded);
    proto::Message m;
    const bool ok = m.ParseFromArray(plain.data(), static_cast<int>(plain.size()));
    wipe(plain);
    std::string* key = m.mutable_call()->mutable_callkey();
    if (!ok || key->size() < 32) {
      wipe(*key);
      throw WaError("offer carries no 32-byte call key");
    }
    Bytes out(key->begin(), key->end());
    wipe(*key);
    return out;
  }

  void onAccept(const std::shared_ptr<Call>& c, const BinaryNode& n, const BinaryNode& a) {
    if (c->incoming_) return;
    updateCodec(*c, a);
    // the device that answered may not be the one we keyed for
    const std::string from = attrOr(n, "from");
    const bool peerDevice = sameUser(from, c->peer_);  // not our own device or the server
    std::shared_ptr<CallMedia> media;
    std::string peer;
    {
      std::lock_guard<std::mutex> lk(c->mu_);
      if (c->phase_ == CallPhase::Ended) return;
      if (peerDevice) {
        c->to_ = from;
        peer = preferQualifiedPeer(c->peerLid_, from);
        if (peer != c->peerLid_) {
          c->peerLid_ = peer;
          media = c->media_;
        }
      }
    }
    if (media) media->rekeyPeer(peer);
    advance(*c, CallPhase::Connecting);
    maybeStartMedia(c);
  }

  // A relay allocation (offer ack, relaylatency, transport); it may elect another peer device.
  void onRelay(const std::shared_ptr<Call>& c, const BinaryNode& n) {
    auto relay = findRelay(n);
    if (!relay) return;
    const bool electedOk = !relay->peerJid.empty() && sameUser(relay->peerJid, c->peer_);
    std::shared_ptr<CallMedia> media;
    std::string peer;
    {
      std::lock_guard<std::mutex> lk(c->mu_);
      if (c->phase_ == CallPhase::Ended) return;
      if (electedOk && relay->peerJid != c->peerLid_) {
        peer = c->peerLid_ = relay->peerJid;
        media = c->media_;
      }
      c->relay_ = std::move(*relay);
    }
    if (media) media->rekeyPeer(peer);
    maybeStartMedia(c);
  }

  // The callee's half of the relay election: echo each probe.
  void onRelayLatency(const Call& c, const BinaryNode& n, const BinaryNode& a) {
    if (!c.incoming_) return;
    const auto probes = binary::getChildren(a, "te");
    // ponytail: a fixed cap, WhatsApp offers a handful of relays; each probe costs us a stanza
    for (const BinaryNode* te : std::span(probes).first(std::min<size_t>(probes.size(), kMaxRelayProbes))) {
      RelayLatencyParams p;
      p.callId = c.id_;
      p.to = attrOr(n, "from");
      p.callCreator = attrOr(a, "call-creator");
      p.latencyMs = decodeLatency(attrOr(*te, "latency"));
      p.relayName = attrOr(*te, "relay_name");
      if (const auto* addr = std::get_if<Bytes>(&te->content)) p.address = *addr;
      send(buildRelayLatency(p));
    }
  }

  // The caller's first <mute_v2> releases our deferred <accept>; later ones are mute changes.
  void onMuteV2(Call& c, const BinaryNode& a) {
    const bool muted = attrOr(a, "mute-state") == "1";
    bool pending = false;
    std::function<void(bool)> fn;
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      c.sawMuteV2_ = true;
      pending = c.acceptPending_;
      fn = c.onPeerMute_;
    }
    if (fn) deliver([&] { fn(muted); });
    if (pending) sendAccept(c);
  }

  void sendAccept(Call& c) {
    AcceptParams p;
    AudioCodec codec = AudioCodec::Mlow;
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      if (!c.acceptPending_ || c.phase_ == CallPhase::Ended) return;
      c.acceptPending_ = false;
      p.callId = c.id_;
      p.to = c.to_;
      p.callCreator = c.creator_;
      p.video = c.video_;
      codec = c.codec_;
    }
    p.id = port_->newStanzaId();
    p.audioRates = {"16000"};
    const bool opus = codec == AudioCodec::Opus;
    // a video accept carries no capability (whatsapp-rust build_answer_signaling)
    if (!p.video) p.capability = blob(opus ? kCapabilityOpusOffer : kCapabilityOffer);
    // without it Android keeps its decoder on MLow
    if (opus) p.voipSettings = Bytes(kOpusAcceptVoipSettings.begin(), kOpusAcceptVoipSettings.end());
    send(buildAccept(p));
  }

  void updateCodec(Call& c, const BinaryNode& a) {
    const CapabilityBit bit = peerCapabilityBit(a, kCapabilityIndexMlow);
    if (bit == CapabilityBit::Unknown) return;  // said nothing: keep what we have
    std::lock_guard<std::mutex> lk(c.mu_);
    c.codec_ = negotiate(opts_.codecPolicy, bit);
  }

  // Media needs the call key and a relay; an incoming call also needs answer().
  void maybeStartMedia(const std::shared_ptr<Call>& c) {
    MediaParams p;
    {
      std::lock_guard<std::mutex> lk(c->mu_);
      if (c->mediaStarted_ || c->phase_ == CallPhase::Ended || c->callKey_.empty() || !c->relay_ ||
          (c->incoming_ && !c->answered_))
        return;
      c->mediaStarted_ = true;
      p = {c->id_, c->selfLid_, c->peerLid_, c->callKey_, *c->relay_, c->incoming_, c, opts_.relayTimeout, {}, {}};
    }
    p.onActive = [w = weak_from_this(), id = c->id_] {
      if (auto e = w.lock()) e->fromMedia(id, std::nullopt);
    };
    p.onEnded = [w = weak_from_this(), id = c->id_](const std::string& reason) {
      if (auto e = w.lock()) e->fromMedia(id, reason);
    };
    const std::string startedFor = p.peerLid;
    std::shared_ptr<CallMedia> media;
    try {
      media = opts_.startMedia ? opts_.startMedia(std::move(p)) : startRelayMedia(std::move(p));
    } catch (const std::exception& e) {
      log::warn("voip: call " + c->id_ + ": media did not start: " + e.what());
      finish(c->id_, "media_failed");
      return;
    }
    std::string peerNow;
    {
      std::lock_guard<std::mutex> lk(c->mu_);
      if (c->phase_ != CallPhase::Ended) {
        c->media_ = media;
        peerNow = c->peerLid_;
      }
    }
    // a re-key that raced the start
    if (media && !peerNow.empty() && peerNow != startedFor) media->rekeyPeer(peerNow);
  }

  // From the media thread: hop to the stanza thread, where callbacks run and
  // where ending the call may join the media thread.
  void fromMedia(const std::string& callId, std::optional<std::string> failure) {
    if (closed_) return;
    port_->schedule(std::chrono::milliseconds(0), [w = weak_from_this(), callId, failure = std::move(failure)] {
      auto e = w.lock();
      auto c = e ? e->find(callId) : nullptr;
      if (!c) return;
      if (failure) e->hangup(*c, *failure);
      else e->advance(*c, CallPhase::Active);
    });
  }

  // Forward-only phase change (Ended goes through end()).
  void advance(Call& c, CallPhase to) {
    std::function<void(CallPhase)> fn;
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      if (c.phase_ >= to) return;
      c.phase_ = to;
      fn = c.onPhase_;
    }
    if (fn) deliver([&] { fn(to); });
  }

  void finish(const std::string& callId, const std::string& reason) {
    std::shared_ptr<Call> c;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (auto it = calls_.find(callId); it != calls_.end()) {
        c = it->second;
        calls_.erase(it);
      }
      std::erase_if(offers_, [&](const auto& kv) { return kv.second == callId; });
    }
    if (c) end(*c, reason);
  }

  void end(Call& c, const std::string& reason) {
    std::shared_ptr<CallMedia> media;
    std::function<void(CallPhase)> onPhase;
    std::function<void(const std::string&)> onEnd;
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      if (c.phase_ == CallPhase::Ended) return;
      c.phase_ = CallPhase::Ended;
      c.endReason_ = reason;
      c.acceptPending_ = false;
      media = std::move(c.media_);
      wipe(c.callKey_);
      c.source_.reset();
      c.sink_.reset();
      c.videoSink_.reset();
      c.videoQueue_.clear();
      onPhase = c.onPhase_;
      onEnd = c.onEnd_;
    }
    media.reset();  // stops and joins it
    deliver([&] {
      if (onPhase) onPhase(CallPhase::Ended);
      if (onEnd) onEnd(reason);
    });
  }

  // The same account, any device; a PN and a LID are compared through the mapping.
  bool sameUser(const std::string& a, const std::string& b) {
    const auto x = binary::jidDecode(a), y = binary::jidDecode(b);
    if (x.user.empty() || y.user.empty()) return false;
    if (x.server == y.server) return x.user == y.user;
    const auto& pn = x.server == "s.whatsapp.net" ? x : y;
    const auto& lid = x.server == "s.whatsapp.net" ? y : x;
    if (pn.server != "s.whatsapp.net" || lid.server != "lid") return false;
    const auto mapped = port_->lidForPn(binary::jidEncode(pn.user, "s.whatsapp.net"));
    return mapped && binary::jidDecode(*mapped).user == lid.user;
  }

  // A live call's stanzas come from its peer (any device), our own devices or the server.
  bool authorized(const Call& c, const std::string& from) {
    if (from.empty()) return false;
    if (binary::jidDecode(from).user.empty()) return true;  // s.whatsapp.net
    return sameUser(from, c.peer_) || sameUser(from, port_->selfLid());
  }

  std::shared_ptr<Call> find(const std::string& callId) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = calls_.find(callId);
    return it == calls_.end() ? nullptr : it->second;
  }

  void sendVideoState(Call& c, int state, std::string dec, std::optional<int> orientation) {
    VideoStateParams p;
    {
      std::lock_guard<std::mutex> lk(c.mu_);
      p = {c.id_, c.to_, c.creator_, port_->newStanzaId(), state, std::move(dec), orientation};
    }
    send(buildVideoState(p));
  }

  void send(BinaryNode n) {
    if (!n.attrs.contains("id")) n.attrs["id"] = port_->newStanzaId();
    port_->send(n);
  }

  // Calls are addressed to the peer's LID: phone numbers and PN JIDs are mapped (USync on a miss).
  std::string resolvePeerLid(std::string target) {
    const auto first = target.find_first_not_of(" \t"), last = target.find_last_not_of(" \t");
    if (first == std::string::npos) throw WaError("voip: empty call target", 400);
    target = target.substr(first, last - first + 1);
    std::string pn;
    if (target.find('@') == std::string::npos) {
      pn = (target.front() == '+' ? target.substr(1) : target) + "@s.whatsapp.net";
    } else {
      const auto jid = binary::jidDecode(target);
      if (jid.server == "lid") return target;
      pn = jid.server == "c.us" ? binary::jidEncode(jid.user, "s.whatsapp.net", jid.device) : target;
    }
    if (auto lid = port_->lidForPn(pn)) return *lid;
    throw WaError("voip: no LID for " + pn + " (not on WhatsApp?)", 404);
  }

  const std::shared_ptr<CallPort> port_;
  const CallClientOptions opts_;

  std::mutex mu_;
  std::map<std::string, std::shared_ptr<Call>> calls_;  // live calls by call id
  std::map<std::string, std::string> offers_;           // our offer's stanza id -> call id
  std::function<void(std::shared_ptr<Call>)> onIncoming_;

  std::recursive_mutex cbMu_;  // held while a user callback runs
  std::atomic<bool> closed_{false};
};

// ---------------------------------------------------------------- Call

Call::Call(std::weak_ptr<CallEngine> engine, std::string id, std::string peer, bool incoming, bool video)
    : engine_(std::move(engine)), id_(std::move(id)), peer_(std::move(peer)), incoming_(incoming), video_(video) {}

CallPhase Call::phase() const {
  std::lock_guard<std::mutex> lk(mu_);
  return phase_;
}
AudioCodec Call::codec() const {
  std::lock_guard<std::mutex> lk(mu_);
  return codec_;
}
bool Call::muted() const {
  std::lock_guard<std::mutex> lk(mu_);
  return muted_;
}

void Call::answer() {
  if (auto e = engine_.lock()) e->answer(*this);
}
void Call::reject() {
  if (auto e = engine_.lock()) e->reject(*this);
}
void Call::hangup() {
  if (auto e = engine_.lock()) e->hangup(*this);
}
void Call::setMuted(bool muted) {
  if (auto e = engine_.lock()) e->setMuted(*this, muted);
}

void Call::setSource(std::shared_ptr<AudioSource> source) {
  std::lock_guard<std::mutex> lk(mu_);
  source_ = std::move(source);
}
void Call::setSink(std::shared_ptr<AudioSink> sink) {
  std::lock_guard<std::mutex> lk(mu_);
  sink_ = std::move(sink);
}
std::shared_ptr<AudioSource> Call::source() const {
  std::lock_guard<std::mutex> lk(mu_);
  return source_;
}
std::shared_ptr<AudioSink> Call::sink() const {
  std::lock_guard<std::mutex> lk(mu_);
  return sink_;
}

void Call::setOnPhase(std::function<void(CallPhase)> fn) {
  std::lock_guard<std::mutex> lk(mu_);
  onPhase_ = std::move(fn);
}
void Call::setOnPeerMute(std::function<void(bool)> fn) {
  std::lock_guard<std::mutex> lk(mu_);
  onPeerMute_ = std::move(fn);
}
// ---------------------------------------------------------------- Call: video

namespace {
constexpr size_t kVideoQueueMax = 8;  // access units waiting for the media thread
}

void Call::gateOnKeyframeLocked(std::function<void()>& ask, bool fresh) {
  keyframeGate_ = true;
  if (fresh || !keyframeAsked_) {
    keyframeAsked_ = true;
    ask = onKeyframeRequest_;
  }
}

void Call::sendVideo(std::span<const uint8_t> annexB, std::chrono::microseconds duration) {
  if (annexB.empty()) return;
  std::function<void()> ask;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (phase_ == CallPhase::Ended || !localVideo_ || videoGate_) return;
    videoQueue_.push_back({Bytes(annexB.begin(), annexB.end()), videoStrideTicks(duration), auHasIdr(annexB)});
    if (videoQueue_.size() > kVideoQueueMax) {  // the encoder outruns the link: never delay audio
      videoQueue_.pop_front();
      gateOnKeyframeLocked(ask, false);
    }
  }
  if (auto e = engine_.lock()) e->askKeyframe(std::move(ask));
}

std::optional<Call::QueuedVideo> Call::takeVideo() {
  std::lock_guard<std::mutex> lk(mu_);
  if (phase_ == CallPhase::Ended || !localVideo_ || videoGate_) {
    videoQueue_.clear();
    return std::nullopt;
  }
  while (!videoQueue_.empty()) {
    QueuedVideo v = std::move(videoQueue_.front());
    videoQueue_.pop_front();
    if (keyframeGate_ && !v.idr) continue;  // undecodable without the keyframe it waits for
    if (v.idr) keyframeGate_ = keyframeAsked_ = false;
    return v;
  }
  return std::nullopt;
}

void Call::requestKeyframe() {
  std::function<void()> ask;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (phase_ == CallPhase::Ended) return;
    gateOnKeyframeLocked(ask, false);
  }
  if (auto e = engine_.lock()) e->askKeyframe(std::move(ask));
}

void Call::peerVideoSeen() {
  std::lock_guard<std::mutex> lk(mu_);
  remoteVideo_ = true;
}

int Call::videoOrientation() const {
  std::lock_guard<std::mutex> lk(mu_);
  return orientation_;
}
bool Call::sendingVideo() const {
  std::lock_guard<std::mutex> lk(mu_);
  return localVideo_ && !videoGate_;
}
bool Call::receivingVideo() const {
  std::lock_guard<std::mutex> lk(mu_);
  return remoteVideo_;
}
void Call::setVideoSink(std::shared_ptr<VideoSink> sink) {
  std::lock_guard<std::mutex> lk(mu_);
  videoSink_ = std::move(sink);
}
std::shared_ptr<VideoSink> Call::videoSink() const {
  std::lock_guard<std::mutex> lk(mu_);
  return videoSink_;
}
void Call::setOnVideoState(std::function<void(const VideoState&)> fn) {
  std::lock_guard<std::mutex> lk(mu_);
  onVideoState_ = std::move(fn);
}
void Call::setOnKeyframeRequest(std::function<void()> fn) {
  std::lock_guard<std::mutex> lk(mu_);
  onKeyframeRequest_ = std::move(fn);
}
void Call::startVideo() {
  if (auto e = engine_.lock()) e->startVideo(*this);
}
void Call::stopVideo() {
  if (auto e = engine_.lock()) e->stopVideo(*this);
}
void Call::acceptVideo() {
  if (auto e = engine_.lock()) e->acceptVideo(*this);
}
void Call::rejectVideo() {
  if (auto e = engine_.lock()) e->rejectVideo(*this);
}
void Call::setVideoOrientation(int quarterTurns) {
  if (auto e = engine_.lock()) e->setVideoOrientation(*this, std::clamp(quarterTurns, 0, 3));
}

void Call::setOnEnd(std::function<void(const std::string&)> fn) {
  std::string reason;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (phase_ != CallPhase::Ended) {
      onEnd_ = std::move(fn);
      return;
    }
    reason = endReason_;
  }
  if (auto e = engine_.lock(); e && fn) e->deliver([&] { fn(reason); });
}

// ---------------------------------------------------------------- the socket

namespace {

class SocketPort : public CallPort {
 public:
  explicit SocketPort(socket::WASocketFull& sock) : sock_(sock), ack_(std::make_shared<AckSlot>()) {
    // onNode handlers stay registered for the socket's life: this one reads the slot
    sock.onNode("CB:ack,class:call", [slot = ack_](const BinaryNode& n) {
      std::function<void(const BinaryNode&)> fn;
      {
        std::lock_guard<std::mutex> lk(slot->mu);
        fn = slot->fn;
      }
      try {
        if (fn) fn(n);
      } catch (const std::exception& e) {
        log::error(std::string("voip: call ack: ") + e.what());
      }
    });
  }

  void hook(std::function<bool(const BinaryNode&)> onCall, std::function<void(const BinaryNode&)> onAck) override {
    sock_.setCallInterceptor(std::move(onCall));
    std::lock_guard<std::mutex> lk(ack_->mu);
    ack_->fn = std::move(onAck);
  }
  void send(const BinaryNode& node) override { sock_.sendNode(node); }
  void schedule(std::chrono::milliseconds delay, std::function<void()> task) override {
    sock_.schedule(delay, std::move(task));
  }
  std::string selfLid() override {
    const auto me = sock_.user();
    if (!me || !me->lid || me->lid->empty()) throw WaError("voip: no own LID on this session", 401);
    return binary::transferDevice(me->id, *me->lid);
  }
  std::string newStanzaId() override {
    const auto me = sock_.user();
    return utils::generateMessageIDV2(me ? me->id : "");
  }
  std::optional<std::string> lidForPn(const std::string& pnJid) override {
    return sock_.signalRepository().lidMapping().getLIDForPN(pnJid);  // USync on a miss
  }
  std::vector<std::string> devices(const std::string& lid) override {
    std::vector<std::string> jids;
    for (const auto& d : sock_.getUSyncDevices({lid}, true, false)) jids.push_back(d.jid);
    return jids;
  }
  std::vector<OfferDeviceKey> encrypt(const std::vector<std::string>& devices, const Bytes& plaintext) override {
    sock_.assertSessions(devices);
    std::vector<OfferDeviceKey> keys;
    for (const auto& jid : devices) {
      auto enc = sock_.signalRepository().encryptMessage(jid, plaintext);
      keys.push_back({jid, std::move(enc.ciphertext), enc.type});
    }
    return keys;
  }
  Bytes decrypt(const std::string& from, const std::string& type, const Bytes& ciphertext) override {
    return sock_.signalRepository().decryptMessage(from, type, ciphertext);
  }
  // The peer's tc-token, required to call a contact with privacy enabled.
  std::optional<Bytes> privacyToken(const std::string& peerLid) override {
    try {
      const std::string jid = utils::resolveTcTokenJid(peerLid, sock_.signalRepository().lidMapping());
      if (auto raw = sock_.keys().getOne(auth::KeyType::TcToken, jid)) {
        auto entry = utils::decodeTcToken(*raw);
        if (!entry.token.empty() && !utils::isTcTokenExpired(entry.timestamp)) return std::move(entry.token);
      }
    } catch (const std::exception& e) {
      log::debug("voip: no tc-token for " + peerLid + ": " + e.what());
    }
    return std::nullopt;
  }
  Bytes deviceIdentity() override {
    proto::ADVSignedDeviceIdentity account;
    const auto creds = sock_.credsView();
    if (creds->account && !account.ParseFromArray(creds->account->data(), static_cast<int>(creds->account->size())))
      log::warn("creds.account is not a valid ADVSignedDeviceIdentity");
    return auth::encodeSignedDeviceIdentity(account, true);
  }

 private:
  struct AckSlot {
    std::mutex mu;
    std::function<void(const BinaryNode&)> fn;
  };
  socket::WASocketFull& sock_;
  std::shared_ptr<AckSlot> ack_;
};

}  // namespace

// ---------------------------------------------------------------- CallClient

CallClient::CallClient(socket::WASocketFull& sock, CallClientOptions options)
    : CallClient(std::make_shared<SocketPort>(sock), std::move(options)) {}

CallClient::CallClient(std::shared_ptr<CallPort> port, CallClientOptions options)
    : engine_(std::make_shared<CallEngine>(std::move(port), std::move(options))) {
  engine_->install();
}

CallClient::~CallClient() { engine_->close(); }

std::shared_ptr<Call> CallClient::call(const std::string& target, bool video) { return engine_->dial(target, video); }

void CallClient::setOnIncomingCall(std::function<void(std::shared_ptr<Call>)> fn) {
  engine_->setOnIncoming(std::move(fn));
}

}  // namespace wa::voip
