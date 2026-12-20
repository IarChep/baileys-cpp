#pragma once
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

#include "wa_proto.h"
#include "auth/auth_state.h"
#include "binary/node.h"
#include "config.h"
#include "crypto/curve.h"
#include "events.h"
#include "noise/noise_handler.h"
#include "signal/repository.h"
#include "socket/usync.h"
#include "socket/ws_client.h"
#include "utils/event_buffer.h"
#include "utils/http.h"
#include "wa_error.h"

namespace wa::socket {

// ---- events (Types/Events.ts) ----

struct ConnectionUpdate {                 // 'connection.update'
  std::optional<std::string> connection;  // "connecting"|"open"|"close"
  std::optional<std::string> qr;
  std::optional<int> lastDisconnectReason;
  std::optional<std::string> error;  // human-readable reason on "close"
  bool isNewLogin = false;
  std::optional<bool> receivedPendingNotifications;
  std::optional<bool> isOnline;  // our presence (available/unavailable) was sent
  struct ReachoutTimelock {
    bool isActive = false;
    std::optional<int64_t> timeEnforcementEndsMs;
    std::string enforcementType;
  };
  std::optional<ReachoutTimelock> reachoutTimeLock;
};

struct CredsUpdate {  // 'creds.update': creds changed, persist them now
  const auth::AuthCreds& creds;
};

// DisconnectReason ints, ported from Baileys/src/Types/index.ts.
enum DisconnectReason {
  kConnectionClosed = 428,
  kConnectionLost = 408,
  kConnectionReplaced = 440,
  kTimedOut = 408,
  kLoggedOut = 401,
  kBadSession = 500,
  kRestartRequired = 515,
  kMultideviceMismatch = 411,
  kForbidden = 403,
  kUnavailableService = 503,
};

// Defaults/index.ts
constexpr uint32_t kMinPreKeyCount = 5;
constexpr uint32_t kInitialPreKeyCount = 812;
constexpr int kUploadTimeoutMs = 30'000;

// What the MAIN thread should do once a WASocket finishes.
enum class NextAction { None, Reconnect, Exit };

NextAction actionForDisconnect(int statusCode);
int statusCodeFromStreamError(const binary::BinaryNode& node);

// The WhatsApp Web socket (Baileys makeWASocket). One instance = one
// connection attempt; create a new one with the same AuthState to reconnect.
//
// THREADING
//   - the WebSocket's I/O thread (wa-ws): Noise decrypt, node decode, and routing
//     of replies to waiting query()/awaitQuery() calls. It never runs handlers or
//     listeners.
//   - worker thread: runs stanza handlers (onNode) and emits all events.
//     Handlers and listeners may block on query() / awaitQuery().
//   - any thread: sendNode()/query()/sendQuery() and the public API.
class WASocket {
 public:
  WASocket(auth::Config cfg, auth::AuthState& auth);
  virtual ~WASocket();
  WASocket(const WASocket&) = delete;
  WASocket& operator=(const WASocket&) = delete;

  void connect();
  // Blocks until the connection has ended and "close" was emitted.
  NextAction waitForClose();
  std::optional<int> lastDisconnectReason() const;

  EventEmitter ev;
  // Baileys' event buffer behind `ev`: ev.buffer() / ev.flush(), and
  // eventBuffer().process(handler) for consolidated batches.
  EventBuffer& eventBuffer() { return *evBuffer_; }

  // ---- socket.ts API ----
  std::string generateMessageTag();
  // Where the connection's time went, for the app's log (-1: not reached yet): the DNS lookup
  // (0: the remembered address answered, see Config::addressCache), the TCP connect, the TLS
  // handshake and the WebSocket upgrade of the attempt that stood, the Noise handshake, the login
  // (CB:success to "open": pre-keys, passive iq, digest), and all of it from connect() to "open".
  struct ConnectTimings {
    int dnsMs = -1, tcpMs = -1, tlsMs = -1, upgradeMs = -1, noiseMs = -1, loginMs = -1, totalMs = -1;
    int attempts = 0;  // WebSocket connects: more than 1 when a stalled one was begun again
  };
  [[nodiscard]] ConnectTimings connectTimings() const;
  void sendNode(const binary::BinaryNode& node);
  // Sends `node` (an id is generated if missing) and waits for the stanza with
  // the same id. Throws WaError on timeout (408), connection loss (428) or an
  // <error/> child in the reply.
  binary::BinaryNode query(binary::BinaryNode node, std::optional<std::chrono::milliseconds> timeout = std::nullopt);
  // query() in two halves: sendQuery() sends and returns at once, awaitQuery() waits for the
  // reply (the timeout counts from the send). Queries sent one after another before the first is
  // awaited travel together - Baileys' Promise.all over queries - without a thread per query.
  // A PendingQuery dropped without awaitQuery() has its reply ignored. It may outlive the socket.
 private:
  struct PendingTable;

 public:
  class PendingQuery {
   public:
    PendingQuery(PendingQuery&& o) noexcept;
    PendingQuery& operator=(PendingQuery&&) = delete;
    PendingQuery(const PendingQuery&) = delete;
    ~PendingQuery();

   private:
    friend class WASocket;
    PendingQuery(std::weak_ptr<PendingTable> table, std::string id, std::future<binary::BinaryNode> reply,
                 std::chrono::steady_clock::time_point deadline);
    std::weak_ptr<PendingTable> table_;  // empty once moved from, awaited or timed out
    std::string id_;
    std::future<binary::BinaryNode> reply_;
    std::chrono::steady_clock::time_point deadline_;
  };
  [[nodiscard]] PendingQuery sendQuery(binary::BinaryNode node,
                                       std::optional<std::chrono::milliseconds> timeout = std::nullopt);
  binary::BinaryNode awaitQuery(PendingQuery& q);
  void end(int statusCode, const std::string& error, std::optional<NextAction> action = std::nullopt);
  void logout(const std::string& msg = "");

  int getAvailablePreKeysOnServer();
  void uploadPreKeys(uint32_t count = kMinPreKeyCount);
  void uploadPreKeysToServerIfRequired();
  void digestKeyBundle();
  void rotateSignedPreKey();
  void sendUnifiedSession();

  // Snapshot of the credentials / our account.
  auth::AuthCreds creds() const;
  std::optional<auth::Me> user() const;
  // The current creds without copying them (replaced, never mutated, by
  // updateCreds): for the per-message paths.
  std::shared_ptr<const auth::AuthCreds> credsView() const;
  auth::TransactionalKeyStore& keys() { return *keys_; }
  signal::SignalRepository& signalRepository() { return *signalRepository_; }

  // Pairing-code login (instead of the QR): call once connected, before
  // registration (e.g. on the first QR). `phoneNumber`: digits only, with
  // the country code. Returns the 8-character code to type on the phone
  // (Linked devices > Link with phone number). customPairingCode must be
  // 8 characters.
  std::string requestPairingCode(const std::string& phoneNumber,
                                 const std::optional<std::string>& customPairingCode = std::nullopt);

  // ---- socket.ts odds and ends ----
  // Sends an already-encoded binary node (Noise-framed here).
  void sendRawMessage(const Bytes& data);
  // Waits until the WebSocket is open (throws 428 when it closed first).
  void waitForSocketOpen(std::optional<std::chrono::milliseconds> timeout = std::nullopt);
  // bindWaitForConnectionUpdate: waits for a connection.update that `check`
  // accepts and returns it; throws on timeout (408) or when the connection
  // closes first (428). Not from an event listener (they run on the worker
  // that delivers the update).
  ConnectionUpdate waitForConnectionUpdate(const std::function<bool(const ConnectionUpdate&)>& check,
                                           std::optional<std::chrono::milliseconds> timeout = std::nullopt);
  // Called (on the worker) when the connection ends, before the close event.
  using SocketEndHandler = std::function<void(int statusCode, const std::string& error)>;
  void registerSocketEndHandler(SocketEndHandler handler);
  // Uploads an encoded WAM analytics buffer (wam::encodeWAM).
  binary::BinaryNode sendWAMBuffer(const Bytes& wamBuffer);

  // mex.ts executeWMexQuery: a GraphQL query over <iq xmlns="w:mex">.
  // `variablesJson` is the variables object; returns data[dataPath] (or
  // data when dataPath is empty) as JSON text. Throws WaError on GraphQL
  // errors (their error_code) or a missing path (400).
  std::string executeWMexQuery(const std::string& variablesJson, const std::string& queryId,
                               const std::string& dataPath);
  // Account restrictions (also emitted as connection.update reachoutTimeLock).
  ConnectionUpdate::ReachoutTimelock fetchAccountReachoutTimelock();
  // New-chat message limits: the raw JSON ({quota, used, ...}).
  std::string fetchNewChatMessageCap();

  // USync (socket.ts executeUSyncQuery / onWhatsApp / pnFromLIDUSync).
  std::optional<USyncQueryResult> executeUSyncQuery(const USyncQuery& query);
  struct OnWhatsAppResult {
    std::string jid;
    bool exists;
  };
  // Phone numbers (with or without '+', or PN JIDs) -> registered accounts.
  std::vector<OnWhatsAppResult> onWhatsApp(const std::vector<std::string>& phoneNumbers);
  std::vector<signal::LIDMapping> pnFromLIDUSync(const std::vector<std::string>& jids);

  // Registers a stanza handler, keyed like Baileys' ws.on('CB:...') events:
  // "CB:<tag>", "CB:<tag>,<attr>", "CB:<tag>,<attr>:<value>",
  // "CB:<tag>,<attr>:<value>,<firstChildTag>", "CB:<tag>,,<firstChildTag>".
  // Register before connect().
  using NodeHandler = std::function<void(const binary::BinaryNode&)>;
  void onNode(const std::string& event, NodeHandler handler);

  // Applies `mutate` to the creds under the state lock, then emits CredsUpdate.
  void updateCreds(const std::function<void(auth::AuthCreds&)>& mutate);

  // Waits for the next incoming stanza matching `pred` (it still goes to the
  // handlers too). `start` runs once the waiter is registered (send the
  // request there). Works from any thread, the worker included. Throws
  // WaError on timeout (408) or connection loss (428).
  binary::BinaryNode waitForStanza(std::function<bool(const binary::BinaryNode&)> pred,
                                   std::chrono::milliseconds timeout, const std::function<void()>& start = {});

  bool isOpen() const;  // the WebSocket is open
  // With Config::keepAliveIntervalMs = 0 the app keeps the connection alive:
  // a ping now (any thread), and how long the server has been quiet.
  void sendKeepAlive();
  std::chrono::milliseconds sinceLastReceived() const;
  const auth::Config& config() const { return cfg_; }
  // HTTP settings from the config: CA bundle, fetchAgent proxy, options.headers.
  utils::HttpOptions httpOptions() const;

  // Runs `task` on the worker after `delay` (setTimeout). Returns an id for
  // cancelScheduled(); tasks still pending when the socket ends are dropped.
  uint64_t schedule(std::chrono::milliseconds delay, std::function<void()> task);
  void cancelScheduled(uint64_t id);

 protected:
  // Stops timers, ends the connection and joins the worker. Idempotent. The
  // most-derived socket layer calls it first thing in its destructor, so no
  // handler runs against an already-destroyed layer.
  void shutdown();
  // Queues `task` on the worker thread.
  void post(std::function<void()> task);
  bool onWorkerThread() const { return std::this_thread::get_id() == worker_.get_id(); }
  std::shared_ptr<auth::TransactionalKeyStore> keysPtr() const { return keys_; }

 private:
  // --- transport (noiseMtx_ guards noise_ and the order of sent frames) ---
  void sendFrame(const Bytes& data);        // encrypt + frame + ws send
  void sendFrameLocked(const Bytes& data);  // caller holds noiseMtx_
  void onWsBytes(const Bytes& data);        // IX thread
  void onFrameLocked(Bytes frame);          // IX thread, holds noiseMtx_
  void validateConnectionLocked();          // clientHello

  // --- worker ---
  void workerLoop();
  void schedulerLoop();
  void dispatch(const binary::BinaryNode& node);
  void emitNode(const std::string& key, const binary::BinaryNode& node, bool& handled);

  // --- handlers (socket.ts) ---
  void registerCoreHandlers();
  void handlePairDevice(const binary::BinaryNode& node);
  void qrLoop();
  void handlePairSuccess(const binary::BinaryNode& node);
  void handleSuccess(const binary::BinaryNode& node);
  void handleEdgeRouting(const binary::BinaryNode& node);
  void sendPassiveIq(const std::string& tag);
  void updateServerTimeOffset(const binary::BinaryNode& node);
  void createOwnLidSession(const std::string& myPN, const std::string& myLID);

  void timerLoop();
  void failPendingQueries(int statusCode, const std::string& message);
  void stopThreads();

  auth::Config cfg_;
  auth::AuthState& auth_;
  std::shared_ptr<const auth::AuthCreds> credsView_;  // snapshot of auth_.creds (under stateMtx_)
  std::shared_ptr<auth::TransactionalKeyStore> keys_;
  std::unique_ptr<signal::SignalRepository> signalRepository_;
  log::Sink logSink_;  // Config::logger, serialized; installed on the socket's threads
  std::unique_ptr<EventBuffer> evBuffer_;
  std::atomic<bool> didStartBuffer_{false};
  crypto::KeyPair ephemeral_;
  std::string tagPrefix_;
  std::atomic<uint64_t> epoch_{1};
  // connectTimings(): steady-clock ms of the phases' starts, and what they took.
  std::atomic<int64_t> connectAtMs_{0}, wsOpenAtMs_{0}, successAtMs_{0};
  std::atomic<int> noiseMs_{-1}, loginMs_{-1}, totalMs_{-1};

  std::mutex noiseMtx_;
  std::unique_ptr<noise::NoiseHandler> noise_;
  std::unique_ptr<WsClient> ws_;

  mutable std::mutex stateMtx_;  // creds, flags, timer state (never held while sending)
  bool handshakeDone_ = false;
  bool closed_ = false;
  bool finished_ = false;  // close event emitted, worker done
  NextAction nextAction_ = NextAction::None;
  std::optional<int> lastDisconnectReason_;
  std::chrono::steady_clock::time_point lastRecv_;
  int64_t serverTimeOffsetMs_ = 0;
  std::vector<SocketEndHandler> endHandlers_;  // guarded by stateMtx_
  std::condition_variable stateCv_;            // finished_, handshake, registration, stop

  // pending query() calls by stanza id; shared so a PendingQuery that outlives the socket
  // finds it gone instead of touching freed memory
  struct PendingTable {
    std::mutex mtx;
    std::map<std::string, std::shared_ptr<std::promise<binary::BinaryNode>>> waiting;
  };
  std::shared_ptr<PendingTable> pending_ = std::make_shared<PendingTable>();
  std::mutex pendingMtx_;  // stanzaWaiters_
  struct StanzaWaiter {
    std::function<bool(const binary::BinaryNode&)> pred;
    std::shared_ptr<std::promise<binary::BinaryNode>> promise;
  };
  std::vector<std::shared_ptr<StanzaWaiter>> stanzaWaiters_;

  // worker queue
  std::mutex queueMtx_;
  std::condition_variable queueCv_;
  std::deque<std::function<void()>> queue_;
  bool workerStop_ = false;
  std::thread worker_;

  std::multimap<std::string, NodeHandler> handlers_;

  // QR rotation
  std::vector<std::string> qrRefs_;
  size_t qrIndex_ = 0;
  std::thread qrTimer_;
  std::thread timer_;
  bool stopping_ = false;

  std::mutex uploadMtx_;  // one pre-key upload at a time

  // schedule(): due time -> (id, task)
  std::mutex schedMtx_;
  std::condition_variable schedCv_;
  std::multimap<std::chrono::steady_clock::time_point, std::pair<uint64_t, std::function<void()>>> scheduled_;
  uint64_t nextScheduleId_ = 0;
  bool schedStop_ = false;
  std::thread schedThread_;
  bool shutDown_ = false;
};

}  // namespace wa::socket
