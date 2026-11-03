#include "socket/calls.h"

#include <algorithm>

#include "auth/validate_connection.h"
#include "binary/jid.h"
#include "logger.h"
#include "utils/generics.h"
#include "utils/tc_token.h"
#include "voip/call_engine.h"

namespace wa::socket {

using binary::BinaryNode;

namespace {

class SocketPort : public voip::CallPort {
 public:
  explicit SocketPort(CallsSocket& sock) : sock_(sock), ack_(std::make_shared<AckSlot>()) {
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
  std::vector<voip::OfferDeviceKey> encrypt(const std::vector<std::string>& devices, const Bytes& plaintext) override {
    sock_.assertSessions(devices);
    std::vector<voip::OfferDeviceKey> keys;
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
  CallsSocket& sock_;
  std::shared_ptr<AckSlot> ack_;
};

[[noreturn]] void wrongPhase(const std::string& what, const std::string& callId) {
  throw WaError("call " + callId + ": cannot " + what + " now", 409);
}

}  // namespace

CallsSocket::CallsSocket(auth::Config cfg, auth::AuthState& auth) : CommunitiesSocket(std::move(cfg), auth) {
  if (!config().calls.enabled) return;
  calls_ = voip::CallEngine::create(std::make_shared<SocketPort>(*this), config().calls, ev);
  // on the worker, before "close": the scheduler no longer runs, so the engine emits here
  registerSocketEndHandler([this](int, const std::string&) { calls_->endAll("connection_closed"); });
}

CallsSocket::~CallsSocket() {
  if (calls_) calls_->close();
  shutdown();
}

namespace {
// The live call `callId`; throws why there is none.
std::shared_ptr<voip::Call> live(const voip::CallEngine* engine, const std::string& callId) {
  if (!engine) throw WaError("calls disabled: Config::calls.enabled", 412);
  if (auto c = engine->find(callId)) return c;
  throw WaError("no live call " + callId, 404);
}
}  // namespace

std::string CallsSocket::offerCall(const std::string& target, OfferCallOptions o) {
  if (!calls_) throw WaError("calls disabled: Config::calls.enabled", 412);
  return calls_->dial(target, o.video)->id();
}

void CallsSocket::acceptCall(const std::string& callId) {
  if (!live(calls_.get(), callId)->answer()) wrongPhase("accept", callId);
}

void CallsSocket::rejectCall(const std::string& callId, const std::string& callFrom) {
  // only for the call's own peer: a CallUpdate "offer" from someone else reusing the id
  // (the engine ignored it) must not end the tracked call
  auto c = calls_ ? calls_->find(callId) : nullptr;
  if (c && binary::jidDecode(callFrom).user == binary::jidDecode(c->peer()).user) {
    if (!c->reject()) wrongPhase("reject", callId);
    return;
  }
  MessagesRecvSocket::rejectCall(callId, callFrom);
}

void CallsSocket::terminateCall(const std::string& callId) { live(calls_.get(), callId)->hangup(); }

void CallsSocket::setCallMuted(const std::string& callId, bool muted) { live(calls_.get(), callId)->setMuted(muted); }

void CallsSocket::setCallAudio(const std::string& callId, std::shared_ptr<voip::AudioSource> source,
                               std::shared_ptr<voip::AudioSink> sink) {
  auto c = live(calls_.get(), callId);
  c->setSource(std::move(source));
  c->setSink(std::move(sink));
}

void CallsSocket::setCallVideoSink(const std::string& callId, std::shared_ptr<voip::VideoSink> sink) {
  live(calls_.get(), callId)->setVideoSink(std::move(sink));
}

void CallsSocket::startCallVideo(const std::string& callId) { live(calls_.get(), callId)->startVideo(); }

void CallsSocket::stopCallVideo(const std::string& callId) { live(calls_.get(), callId)->stopVideo(); }

void CallsSocket::acceptCallVideo(const std::string& callId) { live(calls_.get(), callId)->acceptVideo(); }

void CallsSocket::rejectCallVideo(const std::string& callId) { live(calls_.get(), callId)->rejectVideo(); }

void CallsSocket::setCallVideoOrientation(const std::string& callId, int quarterTurns) {
  live(calls_.get(), callId)->setVideoOrientation(quarterTurns);
}

void CallsSocket::sendCallVideo(const std::string& callId, std::span<const uint8_t> annexB,
                                std::chrono::microseconds duration) {
  live(calls_.get(), callId)->sendVideo(annexB, duration);
}

voip::CallInfo CallsSocket::callInfo(const std::string& callId) const { return live(calls_.get(), callId)->info(); }

}  // namespace wa::socket
