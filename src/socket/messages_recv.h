#pragma once
#include <atomic>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <string>

#include "socket/messages_send.h"
#include "types/contact.h"
#include "utils/cache.h"

namespace wa::socket {

// Socket/messages-recv.ts (makeMessagesRecvSocket): handles incoming
// <message>, <receipt>, <notification>, <call> and <ack> stanzas.
class MessagesRecvSocket : public MessagesSendSocket {
 public:
  MessagesRecvSocket(auth::Config cfg, auth::AuthState& auth);
  ~MessagesRecvSocket() override;
  MessagesRecvSocket(const MessagesRecvSocket&) = delete;
  MessagesRecvSocket& operator=(const MessagesRecvSocket&) = delete;

  // <ack> for a received stanza; errorCode != 0 makes it a NACK.
  void sendMessageAck(const binary::BinaryNode& node, int errorCode = 0);
  void rejectCall(const std::string& callId, const std::string& callFrom);
  // Sees every <call> stanza first, on the worker (voip::CallClient). Returning
  // true means it was handled including its ack: the generic ack is skipped. The
  // CallUpdate event is emitted either way.
  void setCallInterceptor(std::function<bool(const binary::BinaryNode&)> interceptor);
  // Asks the sender to re-encrypt a message we failed to decrypt.
  void sendRetryRequest(const binary::BinaryNode& node, bool forceIncludeKeys = false);
  // Requests older messages of a chat from the phone (history sync on demand).
  std::string fetchMessageHistory(int count, const WAMessageKey& oldestMsgKey, int64_t oldestMsgTimestamp);
  // Asks the phone to resend a message that arrived without content. Runs
  // asynchronously (after 2s); `onRequested` gets the PDO request id.
  void requestPlaceholderResend(const WAMessageKey& key, const std::optional<WAMessage>& msgData = std::nullopt,
                                std::function<void(const std::string& requestId)> onRequested = {});

 protected:
  // server_sync notification: app-state resync (M4).
  virtual void onServerSync(const std::string& collection);
  // link_code_companion_reg notification: pairing-code login (M7).
  virtual void onLinkCodeCompanionReg(const binary::BinaryNode& node);

 private:
  void processNode(const char* type, const binary::BinaryNode& node,
                   void (MessagesRecvSocket::*exec)(const binary::BinaryNode&));
  void handleMessage(const binary::BinaryNode& node);
  void handleReceipt(const binary::BinaryNode& node);
  void handleNotification(const binary::BinaryNode& node);
  void handleCall(const binary::BinaryNode& node);
  void handleBadAck(const binary::BinaryNode& node);

  // returns true when a message stub was produced into `msg`
  bool processNotification(const binary::BinaryNode& node, WAMessage& msg);
  void handleGroupNotification(const binary::BinaryNode& node, const binary::BinaryNode& child, WAMessage& msg);
  void handleDevicesNotification(const binary::BinaryNode& node);
  void handleEncryptNotification(const binary::BinaryNode& node);
  void handleNewsletterNotification(const binary::BinaryNode& node);
  void handleMexNotification(const binary::BinaryNode& node);
  void handleLegacyMexNewsletterNotification(const binary::BinaryNode& node);
  void handlePrivacyTokenNotification(const binary::BinaryNode& node);

  void sendMessagesAgain(const WAMessageKey& key, const std::vector<std::string>& ids,
                         const binary::BinaryNode& retryNode, const binary::BinaryNode& receiptNode);
  bool willSendMessageAgain(const std::string& id, const std::string& participant);
  void updateSendMessageAgainCount(const std::string& id, const std::string& participant);

  void trackTcTokenJid(const std::string& jid);
  void flushTcTokenIndex();

  std::shared_ptr<utils::CacheStore<int>> msgRetryCache_;           // Config::msgRetryCounterCache
  std::shared_ptr<utils::CacheStore<WACallEvent>> callOfferCache_;  // Config::callOfferCache
  utils::TtlCache<std::string, bool> identityAssertDebounce_;
  std::atomic<bool> sendActiveReceipts_{false};

  std::mutex miscMtx_;
  std::set<std::string> inFlightPreKeyLow_;
  std::set<std::string> tcTokenKnownJids_;
  std::optional<uint64_t> tcTokenIndexTimer_;

  std::mutex callInterceptorMtx_;
  std::function<bool(const binary::BinaryNode&)> callInterceptor_;
};

}  // namespace wa::socket
