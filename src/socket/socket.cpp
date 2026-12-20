#include "socket/socket.h"

#include <math.h>  // ::llround: older libstdc++ builds lack std::llround
#include <cctype>
#include <cstdio>
#include <utility>

#include "auth/prekeys.h"
#include "auth/validate_connection.h"
#include "binary/binary.h"
#include "binary/jid.h"
#include "binary/node_utils.h"
#include "common.h"
#include "crypto/cipher.h"
#include "logger.h"
#include "utils/media.h"

namespace wa::socket {

using namespace std::chrono_literals;
using binary::attr;
using binary::attrOr;
using binary::BinaryNode;
using binary::firstChildTag;
using binary::kSWhatsAppNet;
using binary::node;
using Clock = std::chrono::steady_clock;

namespace {
constexpr uint8_t kNoiseWaHeader[] = {87, 65, 6, 3};

// generics.ts generateMdTagPrefix: `${u16be}.${u16be}-` from 4 random bytes.
std::string generateMdTagPrefix() {
  Bytes b = crypto::randomBytes(4);
  return std::to_string((b[0] << 8) | b[1]) + "." + std::to_string((b[2] << 8) | b[3]) + "-";
}

int64_t steadyMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
}

int64_t unixMs() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

void logError(const char* what, const std::exception& e) { log::error(std::string(what) + ": " + e.what()); }
}  // namespace

NextAction actionForDisconnect(int statusCode) {
  switch (statusCode) {
    case kLoggedOut:            // 401: session removed from the phone
    case kForbidden:            // 403: account banned / not allowed
    case 419:                   // UNAUTHORIZED_CODES in Defaults
    case kConnectionReplaced:   // 440: another client took over this session
    case kMultideviceMismatch:  // 411
    case 405:                   // client version rejected; retrying won't help
      return NextAction::Exit;
    default:  // 515 restartRequired, 428, 408, 500, 503, ...
      return NextAction::Reconnect;
  }
}

int statusCodeFromStreamError(const BinaryNode& n) {
  if (auto code = attr(n, "code"))
    if (const auto parsed = parseInt(*code)) return static_cast<int>(*parsed);
  if (firstChildTag(n) == "conflict") return kConnectionReplaced;  // CODE_MAP
  return kBadSession;
}

// ============================================================== lifecycle

WASocket::WASocket(auth::Config cfg, auth::AuthState& authState)
    : cfg_(std::move(cfg)), auth_(authState), credsView_(std::make_shared<const auth::AuthCreds>(auth_.creds)) {
  if (cfg_.logger) {  // Config::logger, called from several threads: one at a time
    logSink_ = [sink = cfg_.logger, mtx = std::make_shared<std::mutex>()](log::Level l, const std::string& m) {
      std::lock_guard<std::mutex> lk(*mtx);
      sink(l, m);
    };
  }
  evBuffer_ = std::make_unique<EventBuffer>(
      ev, [this](std::chrono::milliseconds delay, std::function<void()> task) { schedule(delay, std::move(task)); });
  keys_ = std::make_shared<auth::TransactionalKeyStore>(auth_.keys, cfg_.transactionOpts.maxCommitRetries,
                                                        cfg_.transactionOpts.delayBetweenTriesMs);
  signal::SignalRepository::CredsProvider credsFn = [this]() { return credsView(); };
  signal::LIDMappingStore::PnToLidFn pnToLid = [this](const std::vector<std::string>& jids) {
    return pnFromLIDUSync(jids);
  };
  signalRepository_ = cfg_.makeSignalRepository
                          ? cfg_.makeSignalRepository(std::move(credsFn), *keys_, std::move(pnToLid))
                          : std::make_unique<signal::SignalRepository>(std::move(credsFn), *keys_, std::move(pnToLid));
  if (!signalRepository_) throw std::invalid_argument("Config::makeSignalRepository returned null");
  ephemeral_ = crypto::generateKeyPair();
  tagPrefix_ = generateMdTagPrefix();

  Bytes header(std::begin(kNoiseWaHeader), std::end(kNoiseWaHeader));
  noise_ = std::make_unique<noise::NoiseHandler>(ephemeral_, header, auth_.creds.routingInfo, cfg_.noiseCertRootKey);

  // routingInfo travels in the Noise intro header only. Baileys' `?ED=` query
  // branch compares url.protocol to 'wss' (Node reports 'wss:'), so it never
  // fires in practice; we match the behaviour that is known to work.
  WsOptions wsOpts;
  if (cfg_.waWebSocketUrl.rfind("wss://", 0) == 0) wsOpts.tlsCaFile = resolveTlsCaFile(cfg_.tlsCaFile);
  wsOpts.proxy = cfg_.agent;
  wsOpts.origin = utils::kDefaultOrigin;
  wsOpts.headers = cfg_.options.headers;
  wsOpts.connectTimeoutMs = cfg_.connectTimeoutMs;
  wsOpts.addressCache = cfg_.addressCache;
  wsOpts.ipFamily = cfg_.ipFamily;
  wsOpts.logger = logSink_;
  ws_ = std::make_unique<WsClient>(cfg_.waWebSocketUrl, wsOpts);

  // I/O thread callbacks: never let an exception escape.
  ws_->onOpen = [this]() {
    wsOpenAtMs_ = steadyMs();
    std::lock_guard<std::mutex> lk(noiseMtx_);
    try {
      validateConnectionLocked();
    } catch (const std::exception& e) {
      end(kConnectionClosed, std::string("error in validating connection: ") + e.what());
    }
  };
  ws_->onBytes = [this](const Bytes& data) { onWsBytes(data); };
  ws_->onClose = [this](uint16_t code, std::string reason) {
    while (!reason.empty() && std::isspace(static_cast<unsigned char>(reason.back()))) reason.pop_back();
    const std::string error =
        "Connection Terminated (ws " + std::to_string(code) + (reason.empty() ? "" : ": " + reason) + ")";
    // Nodes received before the close must be handled first (a server
    // `stream:error 515` followed by a close means "restart", not "closed"),
    // as in Node's event loop. Waiting queries can never be answered now, so
    // fail them right away to unblock the worker.
    failPendingQueries(kConnectionClosed, "Connection Closed");
    post([this, error]() { end(kConnectionClosed, error); });
  };

  registerCoreHandlers();
}

WASocket::~WASocket() { shutdown(); }

void WASocket::shutdown() {
  {
    std::lock_guard<std::mutex> lk(stateMtx_);
    if (shutDown_) return;
    shutDown_ = true;
  }
  stopThreads();
  // End first so blocked queries fail and the worker drains to its close task;
  // the WebSocket stays alive until no handler can touch it any more.
  end(kConnectionClosed, "Connection Closed");  // no-op if already ended
  if (worker_.joinable()) worker_.join();
  if (qrTimer_.joinable()) qrTimer_.join();
  ws_.reset();  // joins the I/O thread; its callbacks see closed_ and return
}

utils::HttpOptions WASocket::httpOptions() const {
  utils::HttpOptions http;
  http.keepAlive = true;  // uploads, profile pictures: reuse the media host connection
  http.tlsCaFile = cfg_.tlsCaFile;
  http.proxy = cfg_.fetchAgent;
  http.headers = cfg_.options.headers;
  http.addressCache = cfg_.addressCache;
  http.ipFamily = cfg_.ipFamily;
  return http;
}

WASocket::ConnectTimings WASocket::connectTimings() const {
  const WsClient::ConnectTimes ws = ws_->connectTimes();
  return ConnectTimings{.dnsMs = ws.dnsMs,
                        .tcpMs = ws.tcpMs,
                        .tlsMs = ws.tlsMs,
                        .upgradeMs = ws.upgradeMs,
                        .noiseMs = noiseMs_,
                        .loginMs = loginMs_,
                        .totalMs = totalMs_,
                        .attempts = ws.attempts};
}

void WASocket::connect() {
  connectAtMs_ = steadyMs();
  worker_ = std::thread([this]() {
    setThreadName("wa-worker");
    log::ThreadSinkScope logScope(&logSink_);
    workerLoop();
  });
  schedThread_ = std::thread([this]() {
    setThreadName("wa-sched");
    log::ThreadSinkScope logScope(&logSink_);
    schedulerLoop();
  });
  post([this]() {
    if (creds().me) {  // logged in: buffer until the offline notifications are handled
      ev.buffer();
      didStartBuffer_ = true;
    }
    ev.emit(ConnectionUpdate{.connection = "connecting"});
  });
  timer_ = std::thread([this]() {
    setThreadName("wa-timer");
    log::ThreadSinkScope logScope(&logSink_);
    timerLoop();
  });
  ws_->connect();
}

NextAction WASocket::waitForClose() {
  std::unique_lock<std::mutex> lk(stateMtx_);
  stateCv_.wait(lk, [this]() { return finished_; });
  return nextAction_;
}

std::optional<int> WASocket::lastDisconnectReason() const {
  std::lock_guard<std::mutex> lk(stateMtx_);
  return lastDisconnectReason_;
}

void WASocket::end(int statusCode, const std::string& error, std::optional<NextAction> action) {
  {
    std::lock_guard<std::mutex> lk(stateMtx_);
    if (closed_) return;
    closed_ = true;
    stopping_ = true;
    lastDisconnectReason_ = statusCode;
    nextAction_ = action.value_or(actionForDisconnect(statusCode));
  }
  stateCv_.notify_all();
  failPendingQueries(kConnectionClosed, "Connection Closed");
  // The close event is the worker's last task: everything queued before it
  // still runs (and sees the connection as closed).
  post([this, statusCode, error]() {
    std::vector<SocketEndHandler> handlers;
    {
      std::lock_guard<std::mutex> lk(stateMtx_);
      handlers = endHandlers_;
    }
    for (const auto& h : handlers) {
      try {
        h(statusCode, error);
      } catch (const std::exception& e) {
        logError("error in socket end handler", e);
      }
    }
    ev.emit(ConnectionUpdate{.connection = "close", .lastDisconnectReason = statusCode, .error = error});
    {
      std::lock_guard<std::mutex> lk(queueMtx_);
      workerStop_ = true;
    }
    {
      std::lock_guard<std::mutex> lk(stateMtx_);
      finished_ = true;
    }
    stateCv_.notify_all();
  });
}

void WASocket::stopThreads() {
  {
    std::lock_guard<std::mutex> lk(stateMtx_);
    stopping_ = true;
  }
  stateCv_.notify_all();
  {
    std::lock_guard<std::mutex> lk(schedMtx_);
    schedStop_ = true;
    scheduled_.clear();
  }
  schedCv_.notify_all();
  if (timer_.joinable()) timer_.join();
  if (qrTimer_.joinable()) qrTimer_.join();
  if (schedThread_.joinable()) schedThread_.join();
}

bool WASocket::isOpen() const { return ws_ && ws_->isOpen(); }

uint64_t WASocket::schedule(std::chrono::milliseconds delay, std::function<void()> task) {
  std::lock_guard<std::mutex> lk(schedMtx_);
  const uint64_t id = ++nextScheduleId_;
  if (schedStop_) return id;
  scheduled_.emplace(Clock::now() + delay, std::make_pair(id, std::move(task)));
  schedCv_.notify_all();
  return id;
}

void WASocket::cancelScheduled(uint64_t id) {
  std::lock_guard<std::mutex> lk(schedMtx_);
  for (auto it = scheduled_.begin(); it != scheduled_.end(); ++it) {
    if (it->second.first == id) {
      scheduled_.erase(it);
      return;
    }
  }
}

void WASocket::schedulerLoop() {
  std::unique_lock<std::mutex> lk(schedMtx_);
  while (!schedStop_) {
    if (scheduled_.empty()) {
      schedCv_.wait(lk);
      continue;
    }
    auto first = scheduled_.begin();
    if (first->first > Clock::now()) {
      // a copy: the node may be erased (cancel/stop) while we wait
      const Clock::time_point due = first->first;
      schedCv_.wait_until(lk, due);
      continue;
    }
    std::function<void()> task = std::move(first->second.second);
    scheduled_.erase(first);
    lk.unlock();
    post(std::move(task));
    lk.lock();
  }
}

// ============================================================== transport

void WASocket::sendFrameLocked(const Bytes& data) {
  if (!ws_->isOpen()) throw WaError("Connection Closed", kConnectionClosed);
  ws_->send(noise_->encodeFrame(data));
}

void WASocket::sendFrame(const Bytes& data) {
  std::lock_guard<std::mutex> lk(noiseMtx_);
  sendFrameLocked(data);
}

void WASocket::sendNode(const BinaryNode& n) { sendFrame(binary::encodeBinaryNode(n)); }

void WASocket::validateConnectionLocked() {
  proto::HandshakeMessage msg;
  msg.mutable_clienthello()->set_ephemeral(ephemeral_.pub.data(), ephemeral_.pub.size());
  std::string bytes = msg.SerializeAsString();
  sendFrameLocked(Bytes(bytes.begin(), bytes.end()));
}

void WASocket::onWsBytes(const Bytes& data) {
  std::lock_guard<std::mutex> lk(noiseMtx_);
  bool handshakeDone;
  {
    std::lock_guard<std::mutex> slk(stateMtx_);
    if (closed_) return;
    handshakeDone = handshakeDone_;
  }
  try {
    noise_->decodeFrame(data, [this](Bytes frame) { onFrameLocked(std::move(frame)); });
  } catch (const std::exception& e) {
    if (!handshakeDone)  // cert-chain / handshake crypto failure: never retry into a possible MITM
      end(kBadSession, std::string("noise handshake failed: ") + e.what(), NextAction::Exit);
    else end(kBadSession, std::string("failed to decode frame: ") + e.what());
  }
}

void WASocket::onFrameLocked(Bytes frame) {
  bool handshakeDone;
  auth::AuthCreds creds;
  {
    std::lock_guard<std::mutex> lk(stateMtx_);
    if (closed_) return;
    lastRecv_ = Clock::now();
    handshakeDone = handshakeDone_;
    if (!handshakeDone) creds = auth_.creds;
  }

  if (!handshakeDone) {
    proto::HandshakeMessage serverHello;
    if (!serverHello.ParseFromArray(frame.data(), static_cast<int>(frame.size())))
      throw std::runtime_error("invalid server hello");
    Bytes keyEnc = noise_->processHandshake(serverHello, creds.noiseKey);
    proto::ClientPayload payload =
        creds.me ? auth::generateLoginNode(creds.me->id, cfg_) : auth::generateRegistrationNode(creds, cfg_);
    std::string pstr = payload.SerializeAsString();
    Bytes encPayload = noise_->encrypt(Bytes(pstr.begin(), pstr.end()));

    proto::HandshakeMessage finish;
    finish.mutable_clientfinish()->set_static_(keyEnc.data(), keyEnc.size());
    finish.mutable_clientfinish()->set_payload(encPayload.data(), encPayload.size());
    std::string fstr = finish.SerializeAsString();
    sendFrameLocked(Bytes(fstr.begin(), fstr.end()));
    noise_->finishInit();
    noiseMs_ = static_cast<int>(steadyMs() - wsOpenAtMs_);
    {
      std::lock_guard<std::mutex> lk(stateMtx_);
      handshakeDone_ = true;
    }
    stateCv_.notify_all();  // timer leaves the handshake-timeout phase
    return;
  }

  BinaryNode n = binary::decodeBinaryNode(frame);
  // A reply to one of our query() calls goes straight to the waiting caller
  // (Baileys' `TAG:<id>` event).
  if (auto id = attr(n, "id")) {
    std::shared_ptr<std::promise<BinaryNode>> waiter;
    {
      std::lock_guard<std::mutex> lk(pending_->mtx);
      auto it = pending_->waiting.find(*id);
      if (it != pending_->waiting.end()) {
        waiter = it->second;
        pending_->waiting.erase(it);
      }
    }
    if (waiter) {
      waiter->set_value(std::move(n));
      return;
    }
  }
  {
    std::lock_guard<std::mutex> lk(pendingMtx_);
    for (auto it = stanzaWaiters_.begin(); it != stanzaWaiters_.end(); ++it) {
      if ((*it)->pred(n)) {
        (*it)->promise->set_value(n);
        stanzaWaiters_.erase(it);
        break;
      }
    }
  }
  post([this, n = std::move(n)]() { dispatch(n); });
}

// ============================================================== queries

std::string WASocket::generateMessageTag() { return tagPrefix_ + std::to_string(epoch_++); }

WASocket::PendingQuery::PendingQuery(std::weak_ptr<PendingTable> table, std::string id, std::future<BinaryNode> reply,
                                     std::chrono::steady_clock::time_point deadline)
    : table_(std::move(table)), id_(std::move(id)), reply_(std::move(reply)), deadline_(deadline) {}

WASocket::PendingQuery::PendingQuery(PendingQuery&& o) noexcept
    : table_(std::move(o.table_)), id_(std::move(o.id_)), reply_(std::move(o.reply_)), deadline_(o.deadline_) {}

WASocket::PendingQuery::~PendingQuery() {
  const auto table = table_.lock();  // null after the socket is gone
  if (!table) return;
  std::lock_guard<std::mutex> lk(table->mtx);
  table->waiting.erase(id_);
}

WASocket::PendingQuery WASocket::sendQuery(BinaryNode n, std::optional<std::chrono::milliseconds> timeout) {
  if (!n.attrs.count("id")) n.attrs["id"] = generateMessageTag();
  const std::string id = n.attrs["id"];
  auto waiter = std::make_shared<std::promise<BinaryNode>>();
  {
    std::lock_guard<std::mutex> lk(stateMtx_);
    if (closed_) throw WaError("Connection Closed", kConnectionClosed);
  }
  {
    std::lock_guard<std::mutex> lk(pending_->mtx);
    pending_->waiting[id] = waiter;
  }
  // From here the destructor takes the id out of pending_ again unless the reply is awaited.
  PendingQuery q(
      pending_, id, waiter->get_future(),
      std::chrono::steady_clock::now() + timeout.value_or(std::chrono::milliseconds(cfg_.defaultQueryTimeoutMs)));
  sendNode(n);
  return q;
}

BinaryNode WASocket::awaitQuery(PendingQuery& q) {
  if (!q.reply_.valid()) throw WaError("query already awaited", 400);
  if (q.reply_.wait_until(q.deadline_) != std::future_status::ready) {
    if (const auto table = std::exchange(q.table_, {}).lock()) {  // a late reply is ignored
      std::lock_guard<std::mutex> lk(table->mtx);
      table->waiting.erase(q.id_);
    }
    throw WaError("Timed Out", kTimedOut);
  }
  q.table_.reset();                   // answered: dispatch took it out of pending_
  BinaryNode reply = q.reply_.get();  // rethrows failPendingQueries()
  binary::assertNodeErrorFree(reply);
  return reply;
}

BinaryNode WASocket::query(BinaryNode n, std::optional<std::chrono::milliseconds> timeout) {
  PendingQuery q = sendQuery(std::move(n), timeout);
  return awaitQuery(q);
}

void WASocket::failPendingQueries(int statusCode, const std::string& message) {
  std::map<std::string, std::shared_ptr<std::promise<BinaryNode>>> pending;
  std::vector<std::shared_ptr<StanzaWaiter>> waiters;
  {
    std::lock_guard<std::mutex> lk(pending_->mtx);
    pending.swap(pending_->waiting);
  }
  {
    std::lock_guard<std::mutex> lk(pendingMtx_);
    waiters.swap(stanzaWaiters_);
  }
  for (auto& [id, waiter] : pending) waiter->set_exception(std::make_exception_ptr(WaError(message, statusCode)));
  for (auto& w : waiters) w->promise->set_exception(std::make_exception_ptr(WaError(message, statusCode)));
}

BinaryNode WASocket::waitForStanza(std::function<bool(const BinaryNode&)> pred, std::chrono::milliseconds timeout,
                                   const std::function<void()>& start) {
  auto waiter = std::make_shared<StanzaWaiter>();
  waiter->pred = std::move(pred);
  waiter->promise = std::make_shared<std::promise<BinaryNode>>();
  std::future<BinaryNode> result = waiter->promise->get_future();
  {
    std::lock_guard<std::mutex> lk(stateMtx_);
    if (closed_) throw WaError("Connection Closed", kConnectionClosed);
  }
  {
    std::lock_guard<std::mutex> lk(pendingMtx_);
    stanzaWaiters_.push_back(waiter);
  }
  auto forget = [&]() {
    std::lock_guard<std::mutex> lk(pendingMtx_);
    std::erase(stanzaWaiters_, waiter);
  };
  try {
    if (start) start();
  } catch (...) {
    forget();
    throw;
  }
  if (result.wait_for(timeout) != std::future_status::ready) {
    forget();
    throw WaError("Timed Out", kTimedOut);
  }
  return result.get();
}

// ============================================================== worker

void WASocket::post(std::function<void()> task) {
  {
    std::lock_guard<std::mutex> lk(queueMtx_);
    if (workerStop_) return;
    queue_.push_back(std::move(task));
  }
  queueCv_.notify_one();
}

void WASocket::workerLoop() {
  for (;;) {
    std::function<void()> task;
    {
      std::unique_lock<std::mutex> lk(queueMtx_);
      queueCv_.wait(lk, [this]() { return !queue_.empty() || workerStop_; });
      if (queue_.empty()) return;
      task = std::move(queue_.front());
      queue_.pop_front();
    }
    try {
      task();
    } catch (const std::exception& e) {
      logError("unexpected error in handler", e);  // Baileys onUnexpectedError
    }
  }
}

void WASocket::onNode(const std::string& event, NodeHandler handler) { handlers_.emplace(event, std::move(handler)); }

void WASocket::emitNode(const std::string& key, const BinaryNode& n, bool& handled) {
  auto range = handlers_.equal_range(key);
  for (auto it = range.first; it != range.second; ++it) {
    handled = true;
    it->second(n);
  }
}

// socket.ts onMessageReceived: the same event keys, in the same order.
void WASocket::dispatch(const BinaryNode& n) {
  const std::string& l0 = n.tag;
  const std::string l2 = firstChildTag(n);
  bool handled = false;
  for (const auto& [k, v] : n.attrs) {
    emitNode("CB:" + l0 + "," + k + ":" + v + "," + l2, n, handled);
    emitNode("CB:" + l0 + "," + k + ":" + v, n, handled);
    emitNode("CB:" + l0 + "," + k, n, handled);
  }
  emitNode("CB:" + l0 + ",," + l2, n, handled);
  emitNode("CB:" + l0, n, handled);
}

// ============================================================== creds

auth::AuthCreds WASocket::creds() const { return *credsView(); }

std::shared_ptr<const auth::AuthCreds> WASocket::credsView() const {
  std::lock_guard<std::mutex> lk(stateMtx_);
  return credsView_;
}

std::optional<auth::Me> WASocket::user() const {
  std::lock_guard<std::mutex> lk(stateMtx_);
  return auth_.creds.me;
}

void WASocket::updateCreds(const std::function<void(auth::AuthCreds&)>& mutate) {
  std::shared_ptr<const auth::AuthCreds> updated;
  {
    std::lock_guard<std::mutex> lk(stateMtx_);
    mutate(auth_.creds);
    updated = credsView_ = std::make_shared<const auth::AuthCreds>(auth_.creds);
  }
  stateCv_.notify_all();  // e.g. QR rotation watches `registered`
  // Listeners always run on the worker; from the worker itself emit inline so
  // creds are persisted before the handler continues (e.g. pair-success reply).
  if (onWorkerThread()) ev.emit(CredsUpdate{*updated});
  else post([this, updated]() { ev.emit(CredsUpdate{*updated}); });
}

std::string WASocket::requestPairingCode(const std::string& phoneNumber,
                                         const std::optional<std::string>& customPairingCode) {
  if (customPairingCode && customPairingCode->size() != 8) throw WaError("Custom pairing code must be exactly 8 chars");
  const std::string pairingCode =
      customPairingCode ? *customPairingCode : auth::bytesToCrockford(crypto::randomBytes(5));
  const std::string meId = binary::jidEncode(phoneNumber, "s.whatsapp.net");
  updateCreds([&](auth::AuthCreds& c) {
    c.pairingCode = pairingCode;
    c.me = auth::Me{.id = meId, .name = "~"};
  });
  const auth::AuthCreds c = creds();
  const std::string display = cfg_.browser[1] + " (" + cfg_.browser[0] + ")";
  const std::string platformId = auth::getCompanionPlatformId(cfg_.browser);
  auto bytes = [](const std::string& s) { return Bytes(s.begin(), s.end()); };
  sendNode(node(
      "iq", {{"to", kSWhatsAppNet}, {"type", "set"}, {"id", generateMessageTag()}, {"xmlns", "md"}},
      std::vector<BinaryNode>{node(
          "link_code_companion_reg",
          {{"jid", meId}, {"stage", "companion_hello"}, {"should_show_push_notification", "true"}},
          std::vector<BinaryNode>{node("link_code_pairing_wrapped_companion_ephemeral_pub", {},
                                       auth::wrapCompanionEphemeralPub(pairingCode, c.pairingEphemeralKeyPair.pub)),
                                  node("companion_server_auth_key_pub", {}, c.noiseKey.pub),
                                  node("companion_platform_id", {}, bytes(platformId)),
                                  node("companion_platform_display", {}, bytes(display)),
                                  node("link_code_pairing_nonce", {}, bytes("0"))})}));
  return pairingCode;
}

// ============================================================== socket.ts odds and ends

void WASocket::sendRawMessage(const Bytes& data) { sendFrame(data); }

void WASocket::waitForSocketOpen(std::optional<std::chrono::milliseconds> timeout) {
  const auto deadline =
      std::chrono::steady_clock::now() + timeout.value_or(std::chrono::milliseconds(cfg_.connectTimeoutMs));
  std::unique_lock<std::mutex> lk(stateMtx_);
  while (closed_ || !isOpen()) {  // an ended socket may not have torn its ws down yet
    if (closed_) throw WaError("Connection Closed", kConnectionClosed);
    if (std::chrono::steady_clock::now() >= deadline) throw WaError("Timed Out", kTimedOut);
    stateCv_.wait_for(lk, std::chrono::milliseconds(20));  // the ws layer does not signal opening here
  }
}

ConnectionUpdate WASocket::waitForConnectionUpdate(const std::function<bool(const ConnectionUpdate&)>& check,
                                                   std::optional<std::chrono::milliseconds> timeout) {
  if (onWorkerThread()) throw WaError("waitForConnectionUpdate cannot run on the socket's worker thread");
  std::mutex m;
  std::condition_variable cv;
  std::optional<ConnectionUpdate> found;
  bool closed = false;
  const auto id = ev.on<ConnectionUpdate>([&](const ConnectionUpdate& u) {
    std::lock_guard<std::mutex> lk(m);
    if (found || closed) return;
    if (check(u)) found = u;
    else if (u.connection == "close") closed = true;
    cv.notify_all();
  });
  std::unique_lock<std::mutex> lk(m);
  const bool done = cv.wait_for(lk, timeout.value_or(std::chrono::milliseconds(cfg_.defaultQueryTimeoutMs)),
                                [&] { return found || closed; });
  lk.unlock();
  ev.off(id);
  if (!done) throw WaError("Timed Out", kTimedOut);
  if (!found) throw WaError("Connection Closed", kConnectionClosed);
  return *found;
}

void WASocket::registerSocketEndHandler(SocketEndHandler handler) {
  std::lock_guard<std::mutex> lk(stateMtx_);
  endHandlers_.push_back(std::move(handler));
}

BinaryNode WASocket::sendWAMBuffer(const Bytes& wamBuffer) {
  const auto now = std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
  return query(node(
      "iq", {{"to", kSWhatsAppNet}, {"id", generateMessageTag()}, {"xmlns", "w:stats"}},
      std::vector<BinaryNode>{node("add", {{"t", std::to_string(static_cast<int64_t>(::llround(now)))}}, wamBuffer)}));
}

// ============================================================== handlers

void WASocket::registerCoreHandlers() {
  onNode("CB:xmlstreamend", [this](const BinaryNode&) { end(kConnectionClosed, "Connection Terminated by Server"); });
  onNode("CB:iq,type:set,pair-device", [this](const BinaryNode& n) { handlePairDevice(n); });
  onNode("CB:iq,,pair-success", [this](const BinaryNode& n) { handlePairSuccess(n); });
  onNode("CB:success", [this](const BinaryNode& n) { handleSuccess(n); });
  onNode("CB:stream:error", [this](const BinaryNode& n) {
    const int code = statusCodeFromStreamError(n);
    const std::string l2 = firstChildTag(n);
    const std::string reason = code == kRestartRequired ? "restart required" : (l2.empty() ? "unknown" : l2);
    end(code, "Stream Errored (" + reason + ")");
  });
  onNode("CB:failure", [this](const BinaryNode& n) {
    // `<failure reason="401"/>` on login = logged out from the phone.
    end(static_cast<int>(parseInt(attrOr(n, "reason", "500")).value_or(500)), "Connection Failure");
  });
  onNode("CB:ib,,downgrade_webclient",
         [this](const BinaryNode&) { end(kMultideviceMismatch, "Multi-device beta not joined"); });
  onNode("CB:ib,,offline_preview", [this](const BinaryNode&) {
    sendNode(node("ib", {}, std::vector<BinaryNode>{node("offline_batch", {{"count", "100"}})}));
  });
  onNode("CB:ib,,edge_routing", [this](const BinaryNode& n) { handleEdgeRouting(n); });
  onNode("CB:ib,,offline", [this](const BinaryNode& n) {
    const BinaryNode* child = binary::getChild(n, "offline");
    log::info("handled " + (child ? attrOr(*child, "count", "0") : std::string("0")) +
              " offline messages/notifications");
    if (didStartBuffer_) {
      ev.flush();
      log::trace("flushed events for initial buffer");
    }
    ev.emit(ConnectionUpdate{.receivedPendingNotifications = true});
  });
}

void WASocket::handlePairDevice(const BinaryNode& n) {
  sendNode(node("iq", {{"to", kSWhatsAppNet}, {"type", "result"}, {"id", attrOr(n, "id")}}));

  const BinaryNode* pairDevice = binary::getChild(n, "pair-device");
  {
    std::lock_guard<std::mutex> lk(stateMtx_);
    qrRefs_.clear();
    qrIndex_ = 0;
    for (const BinaryNode* ref : binary::getChildren(*pairDevice, "ref")) {
      if (auto* b = std::get_if<Bytes>(&ref->content)) qrRefs_.emplace_back(b->begin(), b->end());
      else if (auto* s = std::get_if<std::string>(&ref->content)) qrRefs_.push_back(*s);
    }
    // WhatsApp sends pair-device once per connection; a repeat just refreshes
    // the refs the running rotation reads.
    if (qrTimer_.joinable() || stopping_) return;
    // genPairQR: first QR lives 60s, later ones 20s. Created under the lock so
    // shutdown (which joins it) never races with its creation.
    qrTimer_ = std::thread([this]() {
      setThreadName("wa-qr");
      log::ThreadSinkScope logScope(&logSink_);
      qrLoop();
    });
  }
}

void WASocket::qrLoop() {
  {
    std::unique_lock<std::mutex> lk(stateMtx_);
    auto wait = std::chrono::milliseconds(cfg_.qrTimeoutMs ? cfg_.qrTimeoutMs : 60'000);
    while (!stopping_ && !auth_.creds.registered) {
      if (!ws_->isOpen()) return;
      if (qrIndex_ >= qrRefs_.size()) {
        lk.unlock();
        end(kTimedOut, "QR refs attempts ended", NextAction::Exit);
        return;
      }
      const auth::AuthCreds& c = auth_.creds;
      std::string qr = auth::buildPairingQRData(qrRefs_[qrIndex_++], base64Encode(c.noiseKey.pub),
                                                base64Encode(c.signedIdentityKey.pub), c.advSecretKey,
                                                auth::getCompanionPlatformId(cfg_.browser));
      post([this, qr]() { ev.emit(ConnectionUpdate{.qr = qr}); });
      stateCv_.wait_for(lk, wait, [this]() { return stopping_ || auth_.creds.registered; });
      wait = std::chrono::milliseconds(cfg_.qrTimeoutMs ? cfg_.qrTimeoutMs : 20'000);
    }
  }
}

void WASocket::handlePairSuccess(const BinaryNode& n) {
  updateServerTimeOffset(n);
  auth::PairingResult r;
  try {
    r = auth::configureSuccessfulPairing(n, creds());
  } catch (const std::exception& e) {
    // HMAC / signature verification failed: nothing is written to creds.
    end(kBadSession, std::string("error in pairing: ") + e.what(), NextAction::Exit);
    return;
  }
  updateCreds([&](auth::AuthCreds& c) {
    c.me = r.me;
    c.account = r.account;
    c.signalIdentities.push_back(r.identity);
    c.platform = r.platform;
    c.registered = true;
  });
  ev.emit(ConnectionUpdate{.isNewLogin = true});
  sendNode(r.reply);
  sendUnifiedSession();
  // The server now restarts the stream (515) -> Reconnect -> login.
}

void WASocket::handleSuccess(const BinaryNode& n) {
  // socket.ts CB:success
  successAtMs_ = steadyMs();
  try {
    updateServerTimeOffset(n);
    uploadPreKeysToServerIfRequired();
    sendPassiveIq("active");
    try {
      digestKeyBundle();
    } catch (const std::exception& e) {
      logError("failed to run digest after login", e);
    }
  } catch (const std::exception& e) {
    logError("failed to send initial passive iq", e);
  }
  updateCreds([&](auth::AuthCreds& c) {
    if (c.me) c.me->lid = attr(n, "lid");
  });
  loginMs_ = static_cast<int>(steadyMs() - successAtMs_);
  totalMs_ = static_cast<int>(steadyMs() - connectAtMs_);
  ev.emit(ConnectionUpdate{.connection = "open"});
  sendUnifiedSession();

  const std::optional<auth::Me> me = user();
  if (auto lid = attr(n, "lid"); lid && me && !me->id.empty()) {
    // Baileys defers this with process.nextTick; queue it behind "open".
    post([this, pn = me->id, lid = *lid]() { createOwnLidSession(pn, lid); });
  }
}

// socket.ts CB:success tail: record our own PN<->LID mapping and device, and
// move our own sessions to the LID address.
void WASocket::createOwnLidSession(const std::string& myPN, const std::string& myLID) {
  try {
    signalRepository_->lidMapping().storeLIDPNMappings({{myPN, myLID}});
    const binary::FullJid pn = binary::jidDecode(myPN);
    keys_->setOne(auth::KeyType::DeviceList, pn.user, auth::encodeStringArray({std::to_string(pn.device)}));
    signalRepository_->migrateSession(myPN, myLID);
  } catch (const std::exception& e) {
    logError("Failed to create own LID session", e);
  }
}

void WASocket::handleEdgeRouting(const BinaryNode& n) {
  const BinaryNode* edge = binary::getChild(n, "edge_routing");
  auto info = edge ? binary::getChildBuffer(*edge, "routing_info") : std::nullopt;
  if (!info || info->empty()) return;
  updateCreds([&](auth::AuthCreds& c) { c.routingInfo = *info; });
}

void WASocket::sendPassiveIq(const std::string& tag) {
  query(node("iq", {{"to", kSWhatsAppNet}, {"xmlns", "passive"}, {"type", "set"}}, std::vector<BinaryNode>{node(tag)}));
}

void WASocket::updateServerTimeOffset(const BinaryNode& n) {
  auto t = attr(n, "t");
  if (!t) return;
  const auto parsed = parseInt(*t);
  if (!parsed || *parsed <= 0) return;
  std::lock_guard<std::mutex> lk(stateMtx_);
  serverTimeOffsetMs_ = *parsed * 1000 - unixMs();
}

void WASocket::sendUnifiedSession() {
  if (!ws_->isOpen()) return;
  int64_t offset;
  {
    std::lock_guard<std::mutex> lk(stateMtx_);
    offset = serverTimeOffsetMs_;
  }
  constexpr int64_t day = 24LL * 60 * 60 * 1000, week = 7 * day;
  const int64_t id = (unixMs() + offset + 3 * day) % week;
  try {
    sendNode(node("ib", {}, std::vector<BinaryNode>{node("unified_session", {{"id", std::to_string(id)}})}));
  } catch (const std::exception& e) {  // telemetry only
    log::debug(std::string("unified_session not sent: ") + e.what());
  }
}

void WASocket::logout(const std::string& msg) {
  if (auto me = user()) {
    // As WA Web: the server's answer is waited for before the connection goes,
    // so the request is surely out (not lost with the socket's unsent bytes)
    // and the phone drops this device. No answer in 10 s: closed anyway.
    try {
      query(node("iq", {{"to", kSWhatsAppNet}, {"type", "set"}, {"xmlns", "md"}},
                 std::vector<BinaryNode>{
                     node("remove-companion-device", {{"jid", me->id}, {"reason", "user_initiated"}})}),
            std::chrono::milliseconds(10000));
    } catch (const std::exception& e) {
      logError("logout: remove-companion-device not answered", e);
    }
  }
  end(kLoggedOut, msg.empty() ? "Intentional Logout" : msg);
}

// ============================================================== usync

std::optional<USyncQueryResult> WASocket::executeUSyncQuery(const USyncQuery& q) {
  return q.parseResult(query(q.toNode(generateMessageTag())));
}

std::vector<WASocket::OnWhatsAppResult> WASocket::onWhatsApp(const std::vector<std::string>& phoneNumbers) {
  USyncQuery q;
  bool contactEnabled = false;
  for (const std::string& jid : phoneNumbers) {
    if (binary::isLidUser(jid)) continue;  // "LIDs are not supported with onWhatsApp"
    if (!contactEnabled) {
      contactEnabled = true;
      q.withContactProtocol();
    }
    // `+${jid.replace('+', '').split('@')[0]?.split(':')[0]}`
    std::string phone = jid;
    if (auto plus = phone.find('+'); plus != std::string::npos) phone.erase(plus, 1);
    phone = phone.substr(0, phone.find('@'));
    phone = phone.substr(0, phone.find(':'));
    q.withUser(USyncUser().withPhone("+" + phone));
  }
  if (q.users.empty()) return {};
  std::vector<OnWhatsAppResult> out;
  if (auto r = executeUSyncQuery(q))
    for (const USyncResultItem& item : r->list)
      if (item.contact.value_or(false)) out.push_back({item.id, true});
  return out;
}

std::vector<signal::LIDMapping> WASocket::pnFromLIDUSync(const std::vector<std::string>& jids) {
  USyncQuery q;
  q.withLIDProtocol().withContext("background");
  for (const std::string& jid : jids)
    if (!binary::isLidUser(jid)) q.withUser(USyncUser().withId(jid));
  if (q.users.empty()) return {};
  std::vector<signal::LIDMapping> out;
  if (auto r = executeUSyncQuery(q))
    for (const USyncResultItem& item : r->list)
      if (item.lid && !item.lid->empty()) out.push_back({item.id, *item.lid});
  return out;
}

// ============================================================== pre-keys

int WASocket::getAvailablePreKeysOnServer() {
  BinaryNode r = query(node("iq", {{"xmlns", "encrypt"}, {"type", "get"}, {"to", kSWhatsAppNet}},
                            std::vector<BinaryNode>{node("count")}));
  const BinaryNode* count = binary::getChild(r, "count");
  if (!count) throw WaError("missing <count> in pre-key count reply");
  return static_cast<int>(parseInt(attrOr(*count, "value", "0")).value_or(0));
}

void WASocket::uploadPreKeys(uint32_t count) {
  // Concurrent callers wait for the upload already in flight.
  std::unique_lock<std::mutex> inFlight(uploadMtx_, std::try_to_lock);
  if (!inFlight.owns_lock()) {
    std::lock_guard<std::mutex> wait(uploadMtx_);
    return;
  }
  const auto deadline = Clock::now() + std::chrono::milliseconds(kUploadTimeoutMs);
  for (int retry = 0;; ++retry) {
    // Generate + store keys and bump the creds counters atomically, so a
    // retry never reuses ids.
    const std::optional<auth::Me> me = user();
    BinaryNode n = keys_->transaction(
        [&]() {
          auth::AuthState state{creds(), keys_};
          auth::PreKeyUpdate update{};
          BinaryNode built = auth::getNextPreKeysNode(state, count, update);
          updateCreds([&](auth::AuthCreds& c) {
            c.nextPreKeyId = update.nextPreKeyId;
            c.firstUnuploadedPreKeyId = update.firstUnuploadedPreKeyId;
          });
          return built;
        },
        me ? me->id : "upload-pre-keys");
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
    if (left <= 0ms) throw WaError("Pre-key upload timeout", 408);
    try {
      query(n, left);
      return;
    } catch (const WaError& e) {
      if (retry >= 3 || e.statusCode == kConnectionClosed) throw;
      std::this_thread::sleep_for(std::chrono::milliseconds(std::min(1000 << retry, 10'000)));
    }
  }
}

void WASocket::uploadPreKeysToServerIfRequired() {
  try {
    const int preKeyCount = getAvailablePreKeysOnServer();
    const uint32_t count = preKeyCount == 0 ? kInitialPreKeyCount : kMinPreKeyCount;
    const uint32_t currentPreKeyId = creds().nextPreKeyId - 1;
    const bool currentExists =
        currentPreKeyId > 0 && keys_->getOne(auth::KeyType::PreKey, std::to_string(currentPreKeyId));
    const bool lowServerCount = preKeyCount <= static_cast<int>(count);
    const bool missingCurrent = !currentExists && currentPreKeyId > 0;
    if (lowServerCount || missingCurrent) uploadPreKeys(count);
  } catch (const std::exception& e) {
    // Don't fail the login over pre-keys (Baileys logs and continues).
    logError("failed to check/upload pre-keys", e);
  }
}

void WASocket::digestKeyBundle() {
  BinaryNode r = query(node("iq", {{"to", kSWhatsAppNet}, {"type", "get"}, {"xmlns", "encrypt"}},
                            std::vector<BinaryNode>{node("digest")}));
  if (!binary::getChild(r, "digest")) {
    uploadPreKeys();
    throw WaError("encrypt/get digest returned no digest node");
  }
}

void WASocket::rotateSignedPreKey() {
  const auth::AuthCreds c = creds();
  auth::SignedPreKey skey = auth::signedKeyPair(c.signedIdentityKey, c.signedPreKey.keyId + 1);
  query(node("iq", {{"to", kSWhatsAppNet}, {"type", "set"}, {"xmlns", "encrypt"}},
             std::vector<BinaryNode>{node("rotate", {}, std::vector<BinaryNode>{auth::xmppSignedPreKey(skey)})}));
  updateCreds([&](auth::AuthCreds& cr) { cr.signedPreKey = skey; });
}

// ============================================================== timers

// Phase 1: the Noise handshake must finish within connectTimeoutMs.
// Phase 2: keepalive ping every keepAliveIntervalMs; the connection is lost
// when nothing arrived for interval + 5s (startKeepAliveRequest).
void WASocket::timerLoop() {
  std::unique_lock<std::mutex> lk(stateMtx_);
  if (!stateCv_.wait_for(lk, std::chrono::milliseconds(cfg_.connectTimeoutMs),
                         [this]() { return stopping_ || handshakeDone_; })) {
    lk.unlock();
    end(kTimedOut, "Timed Out waiting for the Noise handshake");
    return;
  }
  const auto interval = std::chrono::milliseconds(cfg_.keepAliveIntervalMs);
  if (interval.count() <= 0) {  // the app pings (sendKeepAlive) and judges silence (sinceLastReceived)
    stateCv_.wait(lk, [this]() { return stopping_; });
    return;
  }
  while (!stopping_) {
    if (stateCv_.wait_for(lk, interval, [this]() { return stopping_; })) break;
    if (Clock::now() - lastRecv_ > interval + 5s) {
      lk.unlock();
      end(kConnectionLost, "Connection was lost");
      return;
    }
    lk.unlock();
    sendKeepAlive();
    lk.lock();
  }
}

void WASocket::sendKeepAlive() {
  try {
    sendNode(node("iq", {{"id", generateMessageTag()}, {"to", kSWhatsAppNet}, {"type", "get"}, {"xmlns", "w:p"}},
                  std::vector<BinaryNode>{node("ping")}));
  } catch (const std::exception& e) {  // the close path reports the failure
    log::debug(std::string("keep-alive ping not sent: ") + e.what());
  }
}

std::chrono::milliseconds WASocket::sinceLastReceived() const {
  std::lock_guard<std::mutex> lk(stateMtx_);
  return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - lastRecv_);
}

}  // namespace wa::socket
