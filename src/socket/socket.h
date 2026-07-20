#pragma once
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
  bool isNewLogin = false;
};

// DisconnectReason ints, ported from Baileys/src/Types.
enum DisconnectReason {
  kLoggedOut = 401,
  kRestartRequired = 515,
  kTimedOut = 408,
  kConnectionClosed = 428,
};

// What the MAIN thread should do once a WASocket finishes. Callbacks NEVER tear
// themselves down; they set this and the main loop acts on it.
enum class NextAction { None, Reconnect, Exit };

// Drives handshake -> QR -> pairing -> relogin over one WsClient.
//
// THREADING: WsClient invokes onOpen/onBytes/onClose on IXWebSocket's internal
// thread. Every callback body + the keepalive/qr timer ticks lock mtx_ before
// touching noise_/handshakeDone_/creds_. Teardown/reconnect happens on the MAIN
// thread via waitForClose(); a callback only records NextAction and signals cv_.
class WASocket {
 public:
  WASocket(auth::AuthCreds creds, std::string credsPath, auth::Config cfg);
  ~WASocket();

  void connect();

  // Blocks the main thread until the connection ends; returns what to do next.
  // The updated creds (post-pairing) live in creds() for a reconnect.
  NextAction waitForClose();

  const auth::AuthCreds& creds() const { return creds_; }

  std::function<void(const ConnectionUpdate&)> onConnectionUpdate;
  std::function<void(const auth::AuthCreds&)> onCredsUpdate;

 private:
  void validateConnection();                    // send clientHello
  void onFrame(Bytes frame);                    // decoded noise frame
  void dispatch(const binary::BinaryNode& node);
  void handlePairDevice(const binary::BinaryNode& node);
  void handlePairSuccess(const binary::BinaryNode& node);
  void sendNode(const binary::BinaryNode& node);          // encode+frame+send, caller holds mtx_
  void wsSendRaw(const Bytes& framed);
  std::string genMsgTag();
  // Records desired next action + wakes the main thread. Caller holds mtx_.
  void requestClose(NextAction action, std::optional<int> reason);
  void startKeepalive();
  void stopThreads();  // joins keepalive_ and qrTimer_ (must NOT hold mtx_)

  auth::AuthCreds creds_;
  std::string credsPath_;
  auth::Config cfg_;
  crypto::KeyPair ephemeral_;

  std::mutex mtx_;
  std::unique_ptr<noise::NoiseHandler> noise_;
  std::unique_ptr<WsClient> ws_;
  bool handshakeDone_ = false;

  // QR ref rotation (populated on pair-device).
  std::vector<std::string> qrRefs_;
  size_t qrIndex_ = 0;
  std::string qrNoiseB64_, qrIdentityB64_, qrAdvB64_, qrPlatform_;

  std::thread keepalive_;
  std::thread qrTimer_;
  std::condition_variable timerCv_;  // wakes timer threads on shutdown
  bool stopping_ = false;

  // Main-thread wakeup for teardown/reconnect.
  std::condition_variable cv_;
  bool closed_ = false;
  NextAction nextAction_ = NextAction::None;

  std::string tagPrefix_;
  uint64_t epoch_ = 1;
};

}  // namespace wa::socket
