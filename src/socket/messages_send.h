#pragma once
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "socket/chats.h"
#include "utils/cache.h"
#include "utils/message_retry_manager.h"

namespace wa::socket {

struct JidWithDevice {
  std::string user;
  int device = 0;
  std::string server;
};

// Options of relayMessage (Types/Message.ts MessageRelayOptions subset).
struct MessageRelayOptions {
  std::string messageId;
  // resend to one device only (retry receipts)
  std::optional<std::pair<std::string, int>> participant;  // {jid, count}
  bool useUserDevicesCache = true;
  std::map<std::string, std::string> additionalAttributes;
  std::vector<binary::BinaryNode> additionalNodes;
};

// Socket/messages-send.ts (makeMessagesSocket).
class MessagesSendSocket : public ChatsSocket {
 public:
  MessagesSendSocket(auth::Config cfg, auth::AuthState& auth);
  ~MessagesSendSocket() override;

  // Generic receipt (delivery, read, played, retry, ...). `type` "" = delivery.
  void sendReceipt(const std::string& jid, const std::string& participant, const std::vector<std::string>& messageIds,
                   const std::string& type);
  // Bulk receipts for keys from any chats (keys from us are skipped).
  void sendReceipts(const std::vector<WAMessageKey>& keys, const std::string& type);
  // Marks messages read ('read', or 'read-self' when read receipts are off).
  void readMessages(const std::vector<WAMessageKey>& keys);

  // Fetches pre-key bundles and starts sessions for `jids` lacking one (all of
  // them with force). Returns whether anything was fetched.
  bool assertSessions(const std::vector<std::string>& jids, bool force = false);

  // Sends `message` to `jid` (M2d). Returns the message id.
  virtual std::string relayMessage(const std::string& jid, const proto::Message& message,
                                   const MessageRelayOptions& opts);
  // Peer data operation to our primary device; returns the message id.
  std::string sendPeerDataOperationMessage(const proto::Message_PeerDataOperationRequestMessage& pdo);

  utils::MessageRetryManager* messageRetryManager() { return messageRetryManager_.get(); }
  utils::TtlCache<std::string, std::vector<JidWithDevice>>& userDevicesCache() { return userDevicesCache_; }

 protected:
  std::mutex devicesMtx_;  // devicesMutex

 private:
  utils::TtlCache<std::string, std::vector<JidWithDevice>> userDevicesCache_;
  std::unique_ptr<utils::MessageRetryManager> messageRetryManager_;
};

}  // namespace wa::socket
