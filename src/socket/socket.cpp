#include "socket/socket.h"

#include <chrono>
#include <cstdio>
#include <random>

#include "binary/binary.h"
#include "binary/jid.h"
#include "auth/validate_connection.h"

namespace wa::socket {

using namespace std::chrono_literals;
using binary::BinaryNode;
using binary::S_WHATSAPP_NET;

namespace {
constexpr uint8_t NOISE_WA_HEADER[] = {87, 65, 6, 3};

std::string randomTagPrefix() {
  std::random_device rd;
  std::mt19937 gen(rd());
  std::uniform_int_distribution<int> d(0, 15);
  static const char* hex = "0123456789abcdef";
  std::string s;
  for (int i = 0; i < 4; ++i) s += hex[d(gen)];
  return s + ".--";  // matches generateMdTagPrefix() shape loosely
}
}  // namespace

WASocket::WASocket(auth::AuthCreds creds, std::string credsPath, auth::Config cfg)
    : creds_(std::move(creds)), credsPath_(std::move(credsPath)), cfg_(std::move(cfg)) {
  ephemeral_ = crypto::generateKeyPair();
  tagPrefix_ = randomTagPrefix();

  Bytes header(std::begin(NOISE_WA_HEADER), std::end(NOISE_WA_HEADER));
  noise_ = std::make_unique<noise::NoiseHandler>(ephemeral_, header, creds_.routingInfo);

  std::string url = "wss://web.whatsapp.com/ws/chat";
  if (creds_.routingInfo) {
    url += "?ED=" + base64UrlEncode(*creds_.routingInfo);
  }
  ws_ = std::make_unique<WsClient>(url);

  // Callbacks run on IX's thread; an escaping exception would abort the process,
  // so each catches and closes cleanly instead.
  ws_->onOpen = [this]() {
    std::lock_guard<std::mutex> lk(mtx_);
    try {
      validateConnection();
    } catch (const std::exception& e) {
      std::fprintf(stderr, "onOpen error: %s\n", e.what());
      requestClose(NextAction::Exit, kConnectionClosed);
    }
  };
  ws_->onBytes = [this](Bytes data) {
    std::lock_guard<std::mutex> lk(mtx_);
    try {
      noise_->decodeFrame(data, [this](Bytes frame) { onFrame(std::move(frame)); });
    } catch (const std::exception& e) {
      std::fprintf(stderr, "onBytes error: %s\n", e.what());
      requestClose(NextAction::Exit, kConnectionClosed);
    }
  };
  ws_->onClose = [this](uint16_t code, std::string /*reason*/) {
    std::lock_guard<std::mutex> lk(mtx_);
    if (closed_) return;
    if (onConnectionUpdate) {
      onConnectionUpdate(ConnectionUpdate{
          .connection = "close", .lastDisconnectReason = kConnectionClosed});
    }
    // If we've paired (registered) reconnect; otherwise exit.
    requestClose(creds_.registered ? NextAction::Reconnect : NextAction::Exit,
                 kConnectionClosed);
  };
}

WASocket::~WASocket() { stopThreads(); }

void WASocket::connect() { ws_->connect(); }

std::string WASocket::genMsgTag() { return tagPrefix_ + std::to_string(epoch_++); }

// caller holds mtx_
void WASocket::wsSendRaw(const Bytes& framed) { ws_->send(framed); }

// caller holds mtx_
void WASocket::sendNode(const BinaryNode& node) {
  Bytes encoded = binary::encodeBinaryNode(node);
  wsSendRaw(noise_->encodeFrame(encoded));
}

// caller holds mtx_
void WASocket::validateConnection() {
  proto::HandshakeMessage msg;
  auto* hello = msg.mutable_clienthello();
  hello->set_ephemeral(ephemeral_.pub.data(), ephemeral_.pub.size());
  std::string bytes = msg.SerializeAsString();
  Bytes data(bytes.begin(), bytes.end());
  wsSendRaw(noise_->encodeFrame(data));
}

// caller holds mtx_
void WASocket::onFrame(Bytes frame) {
  if (!handshakeDone_) {
    proto::HandshakeMessage serverHello;
    if (!serverHello.ParseFromArray(frame.data(), static_cast<int>(frame.size()))) {
      requestClose(NextAction::Exit, kConnectionClosed);
      return;
    }
    Bytes keyEnc = noise_->processHandshake(serverHello, creds_.noiseKey);

    proto::ClientPayload payload = creds_.me
        ? auth::generateLoginNode(creds_.me->id, cfg_)
        : auth::generateRegistrationNode(creds_, cfg_);
    std::string pstr = payload.SerializeAsString();
    Bytes pbytes(pstr.begin(), pstr.end());
    Bytes encPayload = noise_->encrypt(pbytes);

    proto::HandshakeMessage finish;
    auto* cf = finish.mutable_clientfinish();
    cf->set_static_(keyEnc.data(), keyEnc.size());
    cf->set_payload(encPayload.data(), encPayload.size());
    std::string fstr = finish.SerializeAsString();
    Bytes fbytes(fstr.begin(), fstr.end());
    wsSendRaw(noise_->encodeFrame(fbytes));

    noise_->finishInit();
    handshakeDone_ = true;
    startKeepalive();
    if (onConnectionUpdate) onConnectionUpdate(ConnectionUpdate{.connection = "connecting"});
    return;
  }
  binary::BinaryNode node = binary::decodeBinaryNode(frame);
  dispatch(node);
}

// caller holds mtx_
void WASocket::dispatch(const BinaryNode& node) {
  if (node.tag == "iq") {
    auto it = node.attrs.find("type");
    bool isSet = it != node.attrs.end() && it->second == "set";
    if (isSet && binary::getChild(node, "pair-device")) {
      handlePairDevice(node);
      return;
    }
    if (binary::getChild(node, "pair-success")) {
      handlePairSuccess(node);
      return;
    }
  } else if (node.tag == "success") {
    if (onConnectionUpdate) onConnectionUpdate(ConnectionUpdate{.connection = "open"});
    return;
  } else if (node.tag == "stream:error") {
    // <stream:error><...code.../></stream:error> — 515 asks for restart.
    int reason = kConnectionClosed;
    auto codeIt = node.attrs.find("code");
    if (codeIt != node.attrs.end()) reason = std::atoi(codeIt->second.c_str());
    if (binary::getChild(node, "conflict")) reason = kLoggedOut;
    if (onConnectionUpdate) {
      onConnectionUpdate(
          ConnectionUpdate{.connection = "close", .lastDisconnectReason = reason});
    }
    requestClose(reason == kLoggedOut ? NextAction::Exit : NextAction::Reconnect, reason);
    return;
  }
  // xmlstreamend / other nodes: ignore for M1.
}

// caller holds mtx_
void WASocket::handlePairDevice(const BinaryNode& node) {
  // Ack the iq.
  BinaryNode iq;
  iq.tag = "iq";
  iq.attrs["to"] = S_WHATSAPP_NET;
  iq.attrs["type"] = "result";
  auto idIt = node.attrs.find("id");
  if (idIt != node.attrs.end()) iq.attrs["id"] = idIt->second;
  sendNode(iq);

  const BinaryNode* pairDevice = binary::getChild(node, "pair-device");
  qrRefs_.clear();
  qrIndex_ = 0;
  for (const BinaryNode* ref : binary::getChildren(*pairDevice, "ref")) {
    if (auto* s = std::get_if<std::string>(&ref->content)) {
      qrRefs_.push_back(*s);
    } else if (auto* b = std::get_if<Bytes>(&ref->content)) {
      qrRefs_.emplace_back(b->begin(), b->end());
    }
  }

  qrNoiseB64_ = base64Encode(creds_.noiseKey.pub);
  qrIdentityB64_ = base64Encode(creds_.signedIdentityKey.pub);
  qrAdvB64_ = creds_.advSecretKey;  // already base64
  qrPlatform_ = auth::getCompanionPlatformId(cfg_.browser);

  // WhatsApp sends pair-device once (all refs in one stanza; rotation is client-side).
  // A second one would make qrTimer_.join() under mtx_ deadlock, so ignore duplicates.
  // ponytail: if WA ever legitimately re-sends pair-device, replace this with a
  // generation-counter + join-outside-lock restart.
  if (qrTimer_.joinable()) return;

  // Rotate refs on a timer thread: first QR lives 60s, subsequent 20s.
  qrTimer_ = std::thread([this]() {
    std::unique_lock<std::mutex> lk(mtx_);
    auto wait = 60s;
    while (!stopping_) {
      if (qrIndex_ >= qrRefs_.size()) {
        if (onConnectionUpdate) {
          onConnectionUpdate(
              ConnectionUpdate{.connection = "close", .lastDisconnectReason = kTimedOut});
        }
        requestClose(NextAction::Exit, kTimedOut);
        return;
      }
      std::string ref = qrRefs_[qrIndex_++];
      std::string qr = auth::buildPairingQRData(ref, qrNoiseB64_, qrIdentityB64_, qrAdvB64_,
                                                 qrPlatform_);
      if (onConnectionUpdate) onConnectionUpdate(ConnectionUpdate{.qr = qr});
      // Wait `wait` or until stopped; predicate returns true only on shutdown so
      // a plain timeout falls through to emit the next ref.
      timerCv_.wait_for(lk, wait, [this]() { return stopping_; });
      wait = 20s;
    }
  });
}

// caller holds mtx_
void WASocket::handlePairSuccess(const BinaryNode& node) {
  try {
    auth::PairingResult r = auth::configureSuccessfulPairing(node, creds_);
    creds_.me = r.me;
    creds_.account = r.account;
    creds_.signalIdentities.push_back(r.identity);
    // ponytail: AuthCreds has no `platform` field in M1; r.platform is dropped.
    creds_.registered = true;
    auth::saveCreds(credsPath_, creds_);
    if (onCredsUpdate) onCredsUpdate(creds_);
    if (onConnectionUpdate) onConnectionUpdate(ConnectionUpdate{.isNewLogin = true});
    sendNode(r.reply);
  } catch (const std::exception&) {
    // Verification failed: do NOT save creds. Close + exit.
    if (onConnectionUpdate) {
      onConnectionUpdate(
          ConnectionUpdate{.connection = "close", .lastDisconnectReason = kLoggedOut});
    }
    requestClose(NextAction::Exit, kLoggedOut);
  }
}

// caller holds mtx_
void WASocket::requestClose(NextAction action, std::optional<int> /*reason*/) {
  if (closed_) return;
  closed_ = true;
  stopping_ = true;
  nextAction_ = action;
  timerCv_.notify_all();
  cv_.notify_all();
}

// caller holds mtx_
void WASocket::startKeepalive() {
  if (keepalive_.joinable()) return;
  keepalive_ = std::thread([this]() {
    std::unique_lock<std::mutex> lk(mtx_);
    while (!stopping_) {
      if (timerCv_.wait_for(lk, 20s, [this]() { return stopping_; })) break;
      if (!ws_->isOpen()) break;
      BinaryNode ping;
      ping.tag = "iq";
      ping.attrs["to"] = S_WHATSAPP_NET;
      ping.attrs["type"] = "get";
      ping.attrs["xmlns"] = "w:p";
      ping.attrs["id"] = genMsgTag();
      BinaryNode inner;
      inner.tag = "ping";
      ping.content = std::vector<BinaryNode>{inner};
      sendNode(ping);
    }
  });
}

// must NOT hold mtx_
void WASocket::stopThreads() {
  {
    std::lock_guard<std::mutex> lk(mtx_);
    stopping_ = true;
    timerCv_.notify_all();
  }
  if (keepalive_.joinable()) keepalive_.join();
  if (qrTimer_.joinable()) qrTimer_.join();
}

NextAction WASocket::waitForClose() {
  std::unique_lock<std::mutex> lk(mtx_);
  cv_.wait(lk, [this]() { return closed_; });
  return nextAction_;
}

}  // namespace wa::socket
