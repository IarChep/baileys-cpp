#pragma once
#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

#include "WAProto.pb.h"
#include "auth/creds.h"
#include "binary/node.h"
#include "config.h"
#include "crypto/curve.h"
#include "noise/noise_handler.h"
#include "socket/ws_client.h"

namespace wa::socket {

struct ConnectionUpdate {
  std::optional<std::string> connection;  // "connecting"|"open"|"close"
  std::optional<std::string> qr;
  std::optional<int> lastDisconnectReason;
  std::optional<std::string> error;  // human-readable reason on "close"
  bool isNewLogin = false;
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

// What the MAIN thread should do once a WASocket finishes. Callbacks NEVER tear
// themselves down; they set this and the main loop acts on it.
enum class NextAction { None, Reconnect, Exit };

// Reconnect unless the server says the session is dead (logged out / banned /
// replaced by another client / client version rejected). Mirrors the Baileys
// example's `shouldReconnect = statusCode !== loggedOut`, widened to the other
// codes where retrying can never succeed.
NextAction actionForDisconnect(int statusCode);

// stream:error -> status code (generics.ts getErrorCodeFromStreamError).
int statusCodeFromStreamError(const binary::BinaryNode& node);

// Drives handshake -> QR -> pairing -> relogin over one WsClient.
//
// THREADING: WsClient invokes onOpen/onBytes/onClose on IXWebSocket's internal
// thread. Every callback body + the timer/qr thread ticks lock mtx_ before
// touching noise_/handshakeDone_/creds_. Teardown/reconnect happens on the MAIN
// thread via waitForClose(); a callback only records NextAction and signals cv_.
// onConnectionUpdate/onCredsUpdate are invoked with mtx_ held and must not call
// back into the socket.
class WASocket {
 public:
  WASocket(auth::AuthCreds creds, std::string credsPath, auth::Config cfg);
  ~WASocket();

  void connect();

  // Blocks the main thread until the connection ends; returns what to do next.
  // The updated creds (post-pairing) live in creds() for a reconnect.
  NextAction waitForClose();

  const auth::AuthCreds& creds() const { return creds_; }
  std::optional<int> lastDisconnectReason() const { return lastDisconnectReason_; }

  std::function<void(const ConnectionUpdate&)> onConnectionUpdate;
  std::function<void(const auth::AuthCreds&)> onCredsUpdate;

 private:
  void validateConnection();                    // send clientHello
  void onFrame(Bytes frame);                    // decoded noise frame
  void dispatch(const binary::BinaryNode& node);
  void handlePairDevice(const binary::BinaryNode& node);
  void handlePairSuccess(const binary::BinaryNode& node);
  void handleSuccess(const binary::BinaryNode& node);
  void handleEdgeRouting(const binary::BinaryNode& node);
  void sendNode(const binary::BinaryNode& node);  // encode+frame+send, caller holds mtx_
  void wsSendRaw(const Bytes& framed);
  std::string genMsgTag();
  void persistCreds();
  void emit(const ConnectionUpdate& u);
  // Ends the connection once: records the reason + next action, emits
  // connection "close" and wakes the main thread. Caller holds mtx_.
  void end(int statusCode, const std::string& error,
           std::optional<NextAction> action = std::nullopt);
  void timerLoop();    // handshake timeout, then keepalive + liveness check
  void stopThreads();  // joins timer_ and qrTimer_ (must NOT hold mtx_)

  auth::AuthCreds creds_;
  std::string credsPath_;
  auth::Config cfg_;
  crypto::KeyPair ephemeral_;

  std::mutex mtx_;
  std::unique_ptr<noise::NoiseHandler> noise_;
  std::unique_ptr<WsClient> ws_;
  bool handshakeDone_ = false;
  std::chrono::steady_clock::time_point lastRecv_;

  // QR ref rotation (populated on pair-device).
  std::vector<std::string> qrRefs_;
  size_t qrIndex_ = 0;
  std::string qrNoiseB64_, qrIdentityB64_, qrAdvB64_, qrPlatform_;

  std::thread timer_;
  std::thread qrTimer_;
  std::condition_variable timerCv_;  // wakes timer threads on shutdown/handshake
  bool stopping_ = false;

  // Main-thread wakeup for teardown/reconnect.
  std::condition_variable cv_;
  bool closed_ = false;
  NextAction nextAction_ = NextAction::None;
  std::optional<int> lastDisconnectReason_;

  std::string tagPrefix_;
  uint64_t epoch_ = 1;
};

}  // namespace wa::socket
