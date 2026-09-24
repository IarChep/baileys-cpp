#include "socket/socket.h"

#include <cctype>
#include <cstdio>

#include "auth/validate_connection.h"
#include "binary/binary.h"
#include "binary/jid.h"
#include "crypto/cipher.h"

namespace wa::socket {

using namespace std::chrono_literals;
using binary::BinaryNode;
using binary::S_WHATSAPP_NET;
using Clock = std::chrono::steady_clock;

namespace {
constexpr uint8_t NOISE_WA_HEADER[] = {87, 65, 6, 3};

// generics.ts generateMdTagPrefix: `${u16be}.${u16be}-` from 4 random bytes.
std::string generateMdTagPrefix() {
  Bytes b = crypto::randomBytes(4);
  unsigned a = (b[0] << 8) | b[1];
  unsigned c = (b[2] << 8) | b[3];
  return std::to_string(a) + "." + std::to_string(c) + "-";
}

std::optional<std::string> attr(const BinaryNode& n, const std::string& key) {
  auto it = n.attrs.find(key);
  if (it == n.attrs.end()) return std::nullopt;
  return it->second;
}

// First child tag — Baileys' "l2" in its `CB:tag,attr:val,l2` event keys.
std::string firstChildTag(const BinaryNode& n) {
  if (auto* kids = std::get_if<std::vector<BinaryNode>>(&n.content)) {
    if (!kids->empty()) return kids->front().tag;
  }
  return "";
}
}  // namespace

NextAction actionForDisconnect(int statusCode) {
  switch (statusCode) {
    case kLoggedOut:             // 401: session removed from the phone
    case kForbidden:             // 403: account banned / not allowed
    case 419:                    // UNAUTHORIZED_CODES in Defaults
    case kConnectionReplaced:    // 440: another client took over this session
    case kMultideviceMismatch:   // 411
    case 405:                    // client version rejected; retrying won't help
      return NextAction::Exit;
    default:                     // 515 restartRequired, 428, 408, 500, 503, ...
      return NextAction::Reconnect;
  }
}

int statusCodeFromStreamError(const BinaryNode& node) {
  if (auto code = attr(node, "code")) {
    try {
      return std::stoi(*code);
    } catch (...) {
    }
  }
  if (firstChildTag(node) == "conflict") return kConnectionReplaced;  // CODE_MAP
  return kBadSession;
}

WASocket::WASocket(auth::AuthCreds creds, std::string credsPath, auth::Config cfg)
    : creds_(std::move(creds)), credsPath_(std::move(credsPath)), cfg_(std::move(cfg)) {
  ephemeral_ = crypto::generateKeyPair();
  tagPrefix_ = generateMdTagPrefix();

  Bytes header(std::begin(NOISE_WA_HEADER), std::end(NOISE_WA_HEADER));
  noise_ = std::make_unique<noise::NoiseHandler>(ephemeral_, header, creds_.routingInfo,
                                                 cfg_.noiseCertRootKey);

  // routingInfo travels in the Noise intro header only. Baileys' `?ED=` query
  // branch compares url.protocol to 'wss' (Node reports 'wss:'), so it never
  // fires in practice; we match the behaviour that is known to work.
  const bool tls = cfg_.waWebSocketUrl.rfind("wss://", 0) == 0;
  ws_ = std::make_unique<WsClient>(cfg_.waWebSocketUrl,
                                   tls ? resolveTlsCaFile(cfg_.tlsCaFile) : "");

  // Callbacks run on IX's thread; an escaping exception would abort the process,
  // so each catches and ends the connection cleanly instead.
  ws_->onOpen = [this]() {
    std::lock_guard<std::mutex> lk(mtx_);
    if (closed_) return;
    try {
      validateConnection();
    } catch (const std::exception& e) {
      end(kConnectionClosed, std::string("error in validating connection: ") + e.what());
    }
  };
  ws_->onBytes = [this](Bytes data) {
    std::lock_guard<std::mutex> lk(mtx_);
    if (closed_) return;
    try {
      noise_->decodeFrame(data, [this](Bytes frame) {
        if (!closed_) onFrame(std::move(frame));
      });
    } catch (const std::exception& e) {
      if (!handshakeDone_) {
        // Cert-chain / handshake crypto failure: never retry into a possible MITM.
        end(kBadSession, std::string("noise handshake failed: ") + e.what(), NextAction::Exit);
      } else {
        end(kBadSession, std::string("failed to decrypt frame: ") + e.what());
      }
    }
  };
  ws_->onClose = [this](uint16_t code, std::string reason) {
    while (!reason.empty() && std::isspace(static_cast<unsigned char>(reason.back())))
      reason.pop_back();
    std::lock_guard<std::mutex> lk(mtx_);
    end(kConnectionClosed, "Connection Terminated (ws " + std::to_string(code) +
                               (reason.empty() ? "" : ": " + reason) + ")");
  };
}

WASocket::~WASocket() {
  stopThreads();
  ws_.reset();  // joins IX's thread; its callbacks see closed_ and return
}

void WASocket::connect() {
  {
    std::lock_guard<std::mutex> lk(mtx_);
    emit(ConnectionUpdate{.connection = "connecting"});
    timer_ = std::thread([this]() { timerLoop(); });
  }
  ws_->connect();
}

std::string WASocket::genMsgTag() { return tagPrefix_ + std::to_string(epoch_++); }

// caller holds mtx_
void WASocket::emit(const ConnectionUpdate& u) {
  if (onConnectionUpdate) onConnectionUpdate(u);
}

// caller holds mtx_
void WASocket::persistCreds() {
  auth::saveCreds(credsPath_, creds_);
  if (onCredsUpdate) onCredsUpdate(creds_);
}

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
  lastRecv_ = Clock::now();
  if (!handshakeDone_) {
    proto::HandshakeMessage serverHello;
    if (!serverHello.ParseFromArray(frame.data(), static_cast<int>(frame.size())))
      throw std::runtime_error("invalid server hello");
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
    timerCv_.notify_all();  // timer leaves handshake-timeout phase -> keepalive
    return;
  }

  BinaryNode node = binary::decodeBinaryNode(frame);
  try {
    dispatch(node);
  } catch (const std::exception& e) {
    // A handler bug on one stanza must not kill the connection (Baileys logs
    // handler errors as "unexpected error" and carries on).
    std::fprintf(stderr, "error handling <%s>: %s\n", node.tag.c_str(), e.what());
  }
}

// caller holds mtx_. Mirrors the `ws.on('CB:...')` handlers in Socket/socket.ts.
void WASocket::dispatch(const BinaryNode& node) {
  const std::string l2 = firstChildTag(node);

  if (node.tag == "xmlstreamend") {
    end(kConnectionClosed, "Connection Terminated by Server");
  } else if (node.tag == "iq") {
    if (attr(node, "type") == "set" && l2 == "pair-device") {
      handlePairDevice(node);
    } else if (l2 == "pair-success") {
      handlePairSuccess(node);
    }
  } else if (node.tag == "success") {
    handleSuccess(node);
  } else if (node.tag == "stream:error") {
    int code = statusCodeFromStreamError(node);
    std::string reason = code == kRestartRequired ? "restart required"
                                                  : (l2.empty() ? "unknown" : l2);
    end(code, "Stream Errored (" + reason + ")");
  } else if (node.tag == "failure") {
    // `<failure reason="401"/>` on login = logged out from the phone.
    int code = kBadSession;
    if (auto r = attr(node, "reason")) {
      try {
        code = std::stoi(*r);
      } catch (...) {
      }
    }
    end(code, "Connection Failure");
  } else if (node.tag == "ib") {
    if (l2 == "edge_routing") handleEdgeRouting(node);
    if (l2 == "downgrade_webclient")
      end(kMultideviceMismatch, "Multi-device beta not joined");
  }
  // Everything else (messages, notifications, receipts, ping results) is
  // out of M1 scope and ignored.
}

// caller holds mtx_
void WASocket::handlePairDevice(const BinaryNode& node) {
  BinaryNode iq;
  iq.tag = "iq";
  iq.attrs["to"] = S_WHATSAPP_NET;
  iq.attrs["type"] = "result";
  if (auto id = attr(node, "id")) iq.attrs["id"] = *id;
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

  // WhatsApp sends pair-device once per connection. If it ever re-sends, the
  // running rotation thread simply picks up the refreshed qrRefs_ above
  // (joining it here, under mtx_, would deadlock).
  if (qrTimer_.joinable()) return;

  // Rotate refs: first QR lives 60s, subsequent ones 20s (socket.ts genPairQR).
  qrTimer_ = std::thread([this]() {
    std::unique_lock<std::mutex> lk(mtx_);
    auto wait = std::chrono::milliseconds(cfg_.qrTimeoutMs ? cfg_.qrTimeoutMs : 60'000);
    while (!stopping_ && !creds_.registered) {
      if (!ws_->isOpen()) return;
      if (qrIndex_ >= qrRefs_.size()) {
        end(kTimedOut, "QR refs attempts ended", NextAction::Exit);
        return;
      }
      std::string ref = qrRefs_[qrIndex_++];
      emit(ConnectionUpdate{.qr = auth::buildPairingQRData(ref, qrNoiseB64_, qrIdentityB64_,
                                                           qrAdvB64_, qrPlatform_)});
      // Wake early on shutdown or once paired; a plain timeout emits the next ref.
      timerCv_.wait_for(lk, wait, [this]() { return stopping_ || creds_.registered; });
      wait = std::chrono::milliseconds(cfg_.qrTimeoutMs ? cfg_.qrTimeoutMs : 20'000);
    }
  });
}

// caller holds mtx_
void WASocket::handlePairSuccess(const BinaryNode& node) {
  auth::PairingResult r;
  try {
    r = auth::configureSuccessfulPairing(node, creds_);
  } catch (const std::exception& e) {
    // HMAC / signature verification failed: do NOT save creds.
    end(kBadSession, std::string("error in pairing: ") + e.what(), NextAction::Exit);
    return;
  }

  creds_.me = r.me;
  creds_.account = r.account;
  creds_.signalIdentities.push_back(r.identity);
  creds_.platform = r.platform;
  creds_.registered = true;
  timerCv_.notify_all();  // stop QR rotation
  try {
    persistCreds();
  } catch (const std::exception& e) {
    end(kBadSession, std::string("failed to save creds: ") + e.what(), NextAction::Exit);
    return;
  }
  emit(ConnectionUpdate{.isNewLogin = true});
  sendNode(r.reply);
  // The server now closes with stream:error 515 -> end() -> Reconnect -> login.
}

// caller holds mtx_
void WASocket::handleSuccess(const BinaryNode& node) {
  // socket.ts CB:success: go active, record our LID, announce "open".
  // (Pre-key upload belongs to the Signal store, which M1 does not have yet.)
  BinaryNode active;
  active.tag = "active";
  BinaryNode iq;
  iq.tag = "iq";
  iq.attrs = {{"to", S_WHATSAPP_NET}, {"xmlns", "passive"}, {"type", "set"}, {"id", genMsgTag()}};
  iq.content = std::vector<BinaryNode>{active};
  sendNode(iq);

  if (creds_.me) {
    auto lid = attr(node, "lid");
    if (lid && creds_.me->lid != lid) {
      creds_.me->lid = lid;
      try {
        persistCreds();
      } catch (const std::exception& e) {
        std::fprintf(stderr, "failed to save creds: %s\n", e.what());
      }
    }
  }
  emit(ConnectionUpdate{.connection = "open"});
}

// caller holds mtx_
void WASocket::handleEdgeRouting(const BinaryNode& node) {
  const BinaryNode* edge = binary::getChild(node, "edge_routing");
  const BinaryNode* info = edge ? binary::getChild(*edge, "routing_info") : nullptr;
  const Bytes* content = info ? std::get_if<Bytes>(&info->content) : nullptr;
  if (!content || content->empty()) return;
  creds_.routingInfo = *content;
  try {
    persistCreds();
  } catch (const std::exception& e) {
    std::fprintf(stderr, "failed to save creds: %s\n", e.what());
  }
}

// caller holds mtx_
void WASocket::end(int statusCode, const std::string& error, std::optional<NextAction> action) {
  if (closed_) return;
  closed_ = true;
  stopping_ = true;
  lastDisconnectReason_ = statusCode;
  nextAction_ = action.value_or(actionForDisconnect(statusCode));
  timerCv_.notify_all();
  cv_.notify_all();
  emit(ConnectionUpdate{
      .connection = "close", .lastDisconnectReason = statusCode, .error = error});
}

// Runs on timer_. Phase 1: the Noise handshake must complete within
// connectTimeoutMs. Phase 2: keepalive ping every keepAliveIntervalMs, and
// declare the connection lost if nothing arrived for interval + 5s.
void WASocket::timerLoop() {
  std::unique_lock<std::mutex> lk(mtx_);
  const auto connectTimeout = std::chrono::milliseconds(cfg_.connectTimeoutMs);
  if (!timerCv_.wait_for(lk, connectTimeout,
                         [this]() { return stopping_ || handshakeDone_; })) {
    end(kTimedOut, "Timed Out waiting for the Noise handshake");
    return;
  }

  const auto interval = std::chrono::milliseconds(cfg_.keepAliveIntervalMs);
  while (!stopping_) {
    if (timerCv_.wait_for(lk, interval, [this]() { return stopping_; })) break;
    if (Clock::now() - lastRecv_ > interval + 5s) {
      end(kConnectionLost, "Connection was lost");
      break;
    }
    if (!ws_->isOpen()) continue;
    BinaryNode ping;
    ping.tag = "iq";
    ping.attrs = {{"id", genMsgTag()}, {"to", S_WHATSAPP_NET}, {"type", "get"}, {"xmlns", "w:p"}};
    BinaryNode inner;
    inner.tag = "ping";
    ping.content = std::vector<BinaryNode>{inner};
    sendNode(ping);
  }
}

// must NOT hold mtx_
void WASocket::stopThreads() {
  {
    std::lock_guard<std::mutex> lk(mtx_);
    stopping_ = true;
    timerCv_.notify_all();
  }
  if (timer_.joinable()) timer_.join();
  if (qrTimer_.joinable()) qrTimer_.join();
}

NextAction WASocket::waitForClose() {
  std::unique_lock<std::mutex> lk(mtx_);
  cv_.wait(lk, [this]() { return closed_; });
  return nextAction_;
}

}  // namespace wa::socket
