#pragma once
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "binary/jid.h"
#include "socket/groups.h"
#include "utils/cache.h"
#include "utils/message_retry_manager.h"
#include "utils/messages.h"

namespace wa::socket {

struct JidWithDevice {
  std::string user;
  int device = 0;
  std::string server;
};

struct DeviceWithJid : JidWithDevice {
  std::string jid;
};

// Types/Message.ts MessageRelayOptions.
struct MessageRelayOptions {
  std::string messageId;  // generated when empty
  // resend to one device only (retry receipts): {jid, retry count}
  std::optional<std::pair<std::string, int>> participant;
  bool useUserDevicesCache = true;
  bool useCachedGroupMetadata = true;
  std::vector<std::string> statusJidList;
  std::map<std::string, std::string> additionalAttributes;
  std::vector<binary::BinaryNode> additionalNodes;
};

// MiscMessageGenerationOptions
struct SendMessageOptions : utils::MessageGenerationOptions {
  std::vector<std::string> statusJidList;
  bool useCachedGroupMetadata = true;
};

// Signal/USync helper (Utils/signal.ts extractDeviceJids): devices to encrypt
// for, skipping our own sending device.
std::vector<binary::FullJid> extractDeviceJids(const std::vector<USyncResultItem>& result, const std::string& myJid,
                                               const std::string& myLid, bool excludeZeroDevices);

// Socket/messages-send.ts (makeMessagesSocket).
class MessagesSendSocket : public GroupsSocket {
 public:
  MessagesSendSocket(auth::Config cfg, auth::AuthState& auth);
  ~MessagesSendSocket() override;

  // Builds and sends a message (text, reaction, poll, delete, edit, ...).
  // Returns the WAMessage as stored locally (also upserted when emitOwnEvents).
  WAMessage sendMessage(const std::string& jid, const utils::AnyMessageContent& content,
                        const SendMessageOptions& options = {});

  // Encrypts `message` for every device of `jid` (or the group) and sends it.
  // Returns the message id.
  std::string relayMessage(const std::string& jid, const proto::Message& message, MessageRelayOptions opts);

  // Generic receipt (delivery, read, played, retry, ...). `type` "" = delivery.
  void sendReceipt(const std::string& jid, const std::string& participant, const std::vector<std::string>& messageIds,
                   const std::string& type);
  // Bulk receipts for keys from any chats (keys from us are skipped).
  void sendReceipts(const std::vector<WAMessageKey>& keys, const std::string& type);
  // Marks messages read ('read', or 'read-self' when read receipts are off).
  void readMessages(const std::vector<WAMessageKey>& keys);

  // Devices of `jids` (from the cache or USync).
  std::vector<DeviceWithJid> getUSyncDevices(const std::vector<std::string>& jids, bool useCache,
                                             bool ignoreZeroDevices);
  // Fetches pre-key bundles and starts sessions for `jids` lacking one (all of
  // them with force). Returns whether anything was fetched.
  bool assertSessions(const std::vector<std::string>& jids, bool force = false);

  // Peer data operation to our primary device; returns the message id.
  std::string sendPeerDataOperationMessage(const proto::Message_PeerDataOperationRequestMessage& pdo);
  // Issues our trusted-contact privacy token to `jids`.
  binary::BinaryNode issuePrivacyTokens(const std::vector<std::string>& jids,
                                        std::optional<int64_t> timestamp = std::nullopt);
  // Sets our member label in a group.
  std::string updateMemberLabel(const std::string& jid, const std::string& memberLabel);

  utils::MessageRetryManager* messageRetryManager() { return messageRetryManager_.get(); }
  utils::TtlCache<std::string, std::vector<JidWithDevice>>& userDevicesCache() { return userDevicesCache_; }

 protected:
  std::mutex devicesMtx_;  // devicesMutex

 private:
  struct ParticipantNodes {
    std::vector<binary::BinaryNode> nodes;
    bool shouldIncludeDeviceIdentity = false;
  };
  ParticipantNodes createParticipantNodes(const std::vector<std::string>& recipientJids, const proto::Message& message,
                                          const std::map<std::string, std::string>& extraAttrs,
                                          const proto::Message* dsmMessage = nullptr);
  proto::Message patchMessage(const proto::Message& msg, const std::vector<std::string>& jids);
  void issueTcTokenAfterSend(const std::string& destinationJid, const std::string& tcTokenJid);

  utils::TtlCache<std::string, std::vector<JidWithDevice>> userDevicesCache_;
  std::unique_ptr<utils::MessageRetryManager> messageRetryManager_;
  std::mutex tcMtx_;
  std::set<std::string> inFlightTcTokenIssuance_;
};

}  // namespace wa::socket
