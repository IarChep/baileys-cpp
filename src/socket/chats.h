#pragma once
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "socket/socket.h"
#include "types/business.h"
#include "types/events.h"
#include "utils/chat_utils.h"
#include "utils/media.h"
#include "utils/process_message.h"

namespace wa::socket {

// Socket/chats.ts (makeChatsSocket): message upserts + processing, history
// sync, app-state sync (chat modifications), presence, privacy, profile and
// blocklist.
class ChatsSocket : public WASocket {
 public:
  ChatsSocket(auth::Config cfg, auth::AuthState& auth);
  ~ChatsSocket() override;
  ChatsSocket(const ChatsSocket&) = delete;
  ChatsSocket& operator=(const ChatsSocket&) = delete;

  // Emits messages.upsert, updates contacts / our push name, then runs
  // processMessage (protocol messages, history sync, reactions, stubs, ...).
  void upsertMessage(const WAMessage& msg, const MessageUpsertType& type);

  // ---- presence ----
  // 'available' | 'unavailable' | 'composing' | 'recording' | 'paused'
  void sendPresenceUpdate(const std::string& type, const std::string& toJid = "");
  // Ask the server for someone's presence (answers arrive as presence.update).
  void presenceSubscribe(const std::string& toJid);

  // ---- privacy ----
  // category -> value, e.g. readreceipts -> all
  std::map<std::string, std::string> fetchPrivacySettings(bool force = false);
  void updateMessagesPrivacy(const std::string& value);  // all | contacts
  void updateCallPrivacy(const std::string& value);      // all | known
  void updateLastSeenPrivacy(const std::string& value);  // all | contacts | contact_blacklist | none
  void updateOnlinePrivacy(const std::string& value);    // all | match_last_seen
  void updateProfilePicturePrivacy(const std::string& value);
  void updateStatusPrivacy(const std::string& value);
  void updateReadReceiptsPrivacy(const std::string& value);  // all | none
  void updateGroupsAddPrivacy(const std::string& value);
  void updateDefaultDisappearingMode(uint32_t duration);
  void updateDisableLinkPreviewsPrivacy(bool disabled);

  // ---- profile / contacts ----
  std::optional<std::string> profilePictureUrl(const std::string& jid, const std::string& type = "preview",
                                               std::optional<std::chrono::milliseconds> timeout = std::nullopt);
  // jid: ours or a group's. The picture (JPEG/PNG/GIF/BMP) is centre-cropped
  // and resized to `width` x `height` (default 640x640), like Baileys.
  void updateProfilePicture(const std::string& jid, const utils::MediaInput& content, int width = 640,
                            int height = 640);
  void removeProfilePicture(const std::string& jid);
  void updateProfileStatus(const std::string& status);
  void updateProfileName(const std::string& name);
  std::vector<USyncResultItem> fetchStatus(const std::vector<std::string>& jids);
  // The verified names of businesses and bots (USyncResultItem::verifiedName; none for a person).
  std::vector<USyncResultItem> fetchVerifiedNames(const std::vector<std::string>& jids);
  std::vector<USyncResultItem> fetchDisappearingDuration(const std::vector<std::string>& jids);
  std::optional<WABusinessProfile> getBusinessProfile(const std::string& jid);
  std::vector<BotListInfo> getBotListV2();
  // 'audio' | 'video'; startTime (unix seconds) for event calls
  std::optional<std::string> createCallLink(const std::string& type, std::optional<int64_t> startTime = std::nullopt);

  // ---- blocklist ----
  std::vector<std::string> fetchBlocklist();
  void updateBlockStatus(const std::string& jid, const std::string& action);  // block | unblock

  // ---- app state (chat modifications) ----
  void resyncAppState(const std::vector<utils::WAPatchName>& collections, bool isInitialSync);
  void appPatch(const utils::WAPatchCreate& patch);
  void chatModify(const utils::ChatModification& mod, const std::string& jid);
  void star(const std::string& jid, const std::vector<std::pair<std::string, bool>>& messages, bool star);
  void addOrEditContact(const std::string& jid, const proto::SyncActionValue_ContactAction& contact);
  void removeContact(const std::string& jid);
  void addLabel(const std::string& jid, const utils::ChatModification::Label& label);
  void addChatLabel(const std::string& jid, const std::string& labelId);
  void removeChatLabel(const std::string& jid, const std::string& labelId);
  void addMessageLabel(const std::string& jid, const std::string& messageId, const std::string& labelId);
  void removeMessageLabel(const std::string& jid, const std::string& messageId, const std::string& labelId);
  void addOrEditQuickReply(const utils::ChatModification::QuickReply& quickReply);
  void removeQuickReply(const std::string& timestamp);

  // ---- misc ----
  std::map<std::string, std::string> fetchProps();  // AB props (also fills serverProps)
  void cleanDirtyBits(const std::string& type, std::optional<int64_t> fromTimestamp = std::nullopt);

  utils::PlaceholderResendCache& placeholderResendCache() { return *placeholderResendCache_; }

  // AB props from fetchProps; Baileys' defaults until fetched.
  struct ServerProps {
    bool privacyTokenOn1to1 = true;          // 10518: attach tctoken to 1:1 messages
    bool profilePicPrivacyToken = true;      // 9666
    bool lidTrustedTokenIssueToLid = false;  // 14303: issue tctokens to the LID
  };
  ServerProps serverProps() const {
    std::lock_guard<std::mutex> lk(privacyMtx_);
    return serverProps_;
  }

  // SyncState (Types/State.ts)
  enum class SyncState { Connecting, AwaitingInitialSync, Syncing, Online };
  SyncState syncState() const;

 private:
  void privacyQuery(const std::string& name, const std::string& value);
  void handlePresenceUpdate(const binary::BinaryNode& node);
  void handleDirty(const binary::BinaryNode& node);
  void onConnectionUpdate(const ConnectionUpdate& u);
  void executeInitQueries();
  // fetchProps / fetchBlocklist / fetchPrivacySettings in halves - the iq, then what its reply
  // does - so that executeInitQueries() sends the three together.
  binary::BinaryNode propsIq();
  std::map<std::string, std::string> applyProps(const binary::BinaryNode& result);
  static binary::BinaryNode blocklistIq();
  static std::vector<std::string> blocklistFrom(const binary::BinaryNode& result);
  static binary::BinaryNode privacyIq();
  std::map<std::string, std::string> applyPrivacySettings(const binary::BinaryNode& result);
  std::optional<std::map<std::string, std::string>> cachedPrivacySettings() const;
  void processHistorySync(const proto::Message_HistorySyncNotification& hist, const WAMessage& msg, bool isLatest);
  bool shouldSyncHistory(const proto::Message_HistorySyncNotification& hist) const;
  void doAppStateSync();
  std::optional<proto::Message_AppStateSyncKeyData> getAppStateSyncKey(const std::string& keyId);
  utils::MediaDownloadOptions mediaDownloadOptions() const;
  void processMutations(const utils::ChatMutationMap& mutations, bool isInitialSync);

  mutable std::mutex privacyMtx_;  // privacy settings, server props, sync state
  std::optional<std::map<std::string, std::string>> privacySettings_;
  ServerProps serverProps_;
  std::shared_ptr<utils::PlaceholderResendCache> placeholderResendCache_;  // Config::placeholderResendCache

  SyncState syncState_ = SyncState::Connecting;
  bool initialBootstrapComplete_ = false, recentSyncComplete_ = false;
  std::optional<uint64_t> awaitingSyncTimer_, historyPausedTimer_;
  std::set<utils::WAPatchName> blockedCollections_;
  std::optional<std::string> lastAppStateKeyId_;
  std::mutex appStatePatchMtx_;
};

}  // namespace wa::socket
