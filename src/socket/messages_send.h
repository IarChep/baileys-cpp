#pragma once
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "binary/jid.h"
#include "socket/newsletter.h"
#include "utils/cache.h"
#include "utils/message_retry_manager.h"
#include "utils/messages.h"

namespace wa::socket {

using wa::JidWithDevice;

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
  // Media upload progress (bytes of the encrypted file sent), on the calling thread.
  std::function<void(uint64_t sent, uint64_t total)> onUploadProgress;
};

// Signal/USync helper (Utils/signal.ts extractDeviceJids): devices to encrypt
// for, skipping our own sending device.
std::vector<binary::FullJid> extractDeviceJids(const std::vector<USyncResultItem>& result, const std::string& myJid,
                                               const std::string& myLid, bool excludeZeroDevices);

// Socket/messages-send.ts (makeMessagesSocket).
class MessagesSendSocket : public NewsletterSocket {
 public:
  MessagesSendSocket(auth::Config cfg, auth::AuthState& auth);
  ~MessagesSendSocket() override;
  MessagesSendSocket(const MessagesSendSocket&) = delete;
  MessagesSendSocket& operator=(const MessagesSendSocket&) = delete;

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

  // ---- media (M3) ----
  struct MediaConnInfo {
    struct Host {
      std::string hostname;
      uint64_t maxContentLengthBytes = 0;
    };
    std::vector<Host> hosts;
    std::string auth;
    int64_t ttl = 0;  // seconds
    std::chrono::steady_clock::time_point fetchDate;
  };
  // The media upload hosts + auth token (w:m media_conn), cached for its ttl.
  MediaConnInfo refreshMediaConn(bool forceGet = false);
  // getWAUploadToServer: POSTs `data` to the first media host that takes it.
  utils::MediaUploadResult waUploadToServer(const Bytes& data, const utils::MediaType& type,
                                            const std::string& fileEncSha256B64,
                                            const std::function<void(uint64_t, uint64_t)>& onSent = {});
  // Asks the phone to re-upload expired media; returns the message with its
  // new directPath/url (also emitted as messages.update). Any thread.
  WAMessage updateMediaMessage(const WAMessage& message);
  // Downloads + decrypts a media message. When the file is gone from the CDN
  // (utils::mediaReuploadRequired: 404/410, or 403 on an expired link) it asks
  // the phone for a re-upload and retries once (Baileys downloadMediaMessage
  // with reuploadRequest).
  Bytes downloadMediaMessage(const WAMessage& message, utils::MediaDownloadOptions opts = {});
  void downloadMediaMessage(const WAMessage& message, const utils::MediaDecryptor::Sink& sink,
                            utils::MediaDownloadOptions opts = {});
  std::string mediaHost();
  std::string getMediaHost() { return mediaHost(); }  // Baileys' name

  utils::MessageRetryManager* messageRetryManager() { return messageRetryManager_.get(); }
  utils::CacheStore<std::vector<JidWithDevice>>& userDevicesCache() { return *userDevicesCache_; }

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

  std::shared_ptr<utils::CacheStore<std::vector<JidWithDevice>>> userDevicesCache_;  // Config::userDevicesCache
  std::unique_ptr<utils::MessageRetryManager> messageRetryManager_;
  std::mutex mediaMtx_;
  std::optional<MediaConnInfo> mediaConn_;
  std::string mediaHost_ = utils::kDefaultMediaHost;
  std::mutex tcMtx_;
  std::set<std::string> inFlightTcTokenIssuance_;
};

}  // namespace wa::socket
