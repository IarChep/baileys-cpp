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
      auto enc = orThrow(sock_.signalRepository().encryptMessage(jid, plaintext));
      keys.push_back({jid, std::move(enc.ciphertext), enc.type});
    }
    return keys;
  }
  Bytes decrypt(const std::string& from, const std::string& type, const Bytes& ciphertext) override {
    return orThrow(sock_.signalRepository().decryptMessage(from, type, ciphertext));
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

std::unexpected<WaError> disabled() { return std::unexpected(WaError("calls disabled: Config::calls.enabled", 412)); }
std::unexpected<WaError> wrongPhase(const std::string& what, const std::string& callId) {
  return std::unexpected(WaError("call " + callId + ": cannot " + what + " now", 409));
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
// The live call `callId`, or why there is none.
std::expected<std::shared_ptr<voip::Call>, WaError> live(const voip::CallEngine* engine, const std::string& callId) {
  if (!engine) return disabled();
  if (auto c = engine->find(callId)) return c;
  return std::unexpected(WaError("no live call " + callId, 404));
}
}  // namespace

std::expected<std::string, WaError> CallsSocket::offerCall(const std::string& target, OfferCallOptions o) {
  if (!calls_) return disabled();
  try {  // ponytail: the engine still throws; Part B of the API plan turns it into values
    return calls_->dial(target, o.video)->id();
  } catch (const WaError& e) {
    return std::unexpected(e);
  }
}

std::expected<void, WaError> CallsSocket::acceptCall(const std::string& callId) {
  auto c = live(calls_.get(), callId);
  if (!c) return std::unexpected(c.error());
  if (!(*c)->answer()) return wrongPhase("accept", callId);
  return {};
}

std::expected<void, WaError> CallsSocket::rejectCall(const std::string& callId, const std::string& callFrom) {
  // only for the call's own peer: a CallUpdate "offer" from someone else reusing the id
  // (the engine ignored it) must not end the tracked call
  auto c = calls_ ? calls_->find(callId) : nullptr;
  if (c && binary::jidDecode(callFrom).user == binary::jidDecode(c->peer()).user) {
    if (!c->reject()) return wrongPhase("reject", callId);
    return {};
  }
  try {
    MessagesRecvSocket::rejectCall(callId, callFrom);
  } catch (const WaError& e) {
    return std::unexpected(e);
  }
  return {};
}

std::expected<void, WaError> CallsSocket::terminateCall(const std::string& callId) {
  auto c = live(calls_.get(), callId);
  if (!c) return std::unexpected(c.error());
  (*c)->hangup();
  return {};
}

std::expected<void, WaError> CallsSocket::setCallMuted(const std::string& callId, bool muted) {
  auto c = live(calls_.get(), callId);
  if (!c) return std::unexpected(c.error());
  (*c)->setMuted(muted);
  return {};
}

std::expected<void, WaError> CallsSocket::setCallAudio(const std::string& callId,
                                                       std::shared_ptr<voip::AudioSource> source,
                                                       std::shared_ptr<voip::AudioSink> sink) {
  auto c = live(calls_.get(), callId);
  if (!c) return std::unexpected(c.error());
  (*c)->setSource(std::move(source));
  (*c)->setSink(std::move(sink));
  return {};
}

std::expected<void, WaError> CallsSocket::setCallVideoSink(const std::string& callId,
                                                           std::shared_ptr<voip::VideoSink> sink) {
  auto c = live(calls_.get(), callId);
  if (!c) return std::unexpected(c.error());
  (*c)->setVideoSink(std::move(sink));
  return {};
}

std::expected<void, WaError> CallsSocket::startCallVideo(const std::string& callId) {
  auto c = live(calls_.get(), callId);
  if (!c) return std::unexpected(c.error());
  (*c)->startVideo();
  return {};
}

std::expected<void, WaError> CallsSocket::stopCallVideo(const std::string& callId) {
  auto c = live(calls_.get(), callId);
  if (!c) return std::unexpected(c.error());
  (*c)->stopVideo();
  return {};
}

std::expected<void, WaError> CallsSocket::acceptCallVideo(const std::string& callId) {
  auto c = live(calls_.get(), callId);
  if (!c) return std::unexpected(c.error());
  (*c)->acceptVideo();
  return {};
}

std::expected<void, WaError> CallsSocket::rejectCallVideo(const std::string& callId) {
  auto c = live(calls_.get(), callId);
  if (!c) return std::unexpected(c.error());
  (*c)->rejectVideo();
  return {};
}

std::expected<void, WaError> CallsSocket::setCallVideoOrientation(const std::string& callId, int quarterTurns) {
  auto c = live(calls_.get(), callId);
  if (!c) return std::unexpected(c.error());
  (*c)->setVideoOrientation(quarterTurns);
  return {};
}

std::expected<void, WaError> CallsSocket::sendCallVideo(const std::string& callId, std::span<const uint8_t> annexB,
                                                        std::chrono::microseconds duration) {
  auto c = live(calls_.get(), callId);
  if (!c) return std::unexpected(c.error());
  (*c)->sendVideo(annexB, duration);
  return {};
}

std::expected<voip::CallInfo, WaError> CallsSocket::callInfo(const std::string& callId) const {
  auto c = live(calls_.get(), callId);
  if (!c) return std::unexpected(c.error());
  return (*c)->info();
}

}  // namespace wa::socket
