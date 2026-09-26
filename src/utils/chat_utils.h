#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "WAProto.pb.h"
#include "auth/creds.h"
#include "binary/node.h"
#include "common.h"
#include "events.h"
#include "types/events.h"
#include "types/message.h"
#include "wa_error.h"

// Port of Baileys/src/Utils/chat-utils.ts (app-state sync: LTHash, patch
// encode/decode, chat modifications, sync actions -> events) and
// Utils/lt-hash.ts / sync-action-utils.ts.
namespace wa::utils {

using WAPatchName = std::string;  // critical_block | critical_unblock_low | regular_high | regular_low | regular
[[nodiscard]] const std::vector<WAPatchName>& allPatchNames();
inline constexpr int kMaxSyncAttempts = 2;

// ---- LTHash (WhatsApp Patch Integrity) ----
// Each value MAC is expanded to 128 bytes (HKDF) and added to / subtracted
// from the hash as 64 little-endian uint16 lanes.
[[nodiscard]] Bytes ltHashSubtractThenAdd(const Bytes& base, const std::vector<Bytes>& subtract,
                                          const std::vector<Bytes>& add);

// 'app-state-sync-version' key-store value: {version, hash, indexValueMap}
struct LTHashState {
  int64_t version = 0;
  Bytes hash = Bytes(128, 0);
  std::map<std::string, Bytes> indexValueMap;  // base64(indexMac) -> valueMac
  std::string toJson() const;                  // Baileys' BufferJSON shape
  static LTHashState fromJson(std::string_view text);
};

// expandAppStateKeys: HKDF(keyData, 160, "WhatsApp Mutation Keys")
struct MutationKeys {
  Bytes indexKey, valueEncryptionKey, valueMacKey, snapshotMacKey, patchMacKey;
};
[[nodiscard]] MutationKeys mutationKeys(const Bytes& keyData);

[[nodiscard]] Bytes generateMac(proto::SyncdMutation_SyncdOperation operation, const Bytes& data, const Bytes& keyId,
                                const Bytes& key);
[[nodiscard]] Bytes generateSnapshotMac(const Bytes& ltHash, int64_t version, const WAPatchName& name,
                                        const Bytes& key);
[[nodiscard]] Bytes generatePatchMac(const Bytes& snapshotMac, const std::vector<Bytes>& valueMacs, int64_t version,
                                     const WAPatchName& name, const Bytes& key);

// AES-256-CBC with the IV prefixed (crypto.ts aesEncrypt / aesDecrypt)
[[nodiscard]] Bytes aesEncryptPrefixedIv(const Bytes& plain, const Bytes& key);
[[nodiscard]] Bytes aesDecryptPrefixedIv(const Bytes& data, const Bytes& key);

// Looks up an app-state sync key by its base64 id.
using AppStateKeyFetcher =
    std::function<std::optional<proto::Message_AppStateSyncKeyData>(const std::string& keyIdB64)>;

// A key we do not have (yet): the collection waits for APP_STATE_SYNC_KEY_SHARE.
struct MissingAppStateKeyError : WaError {
  explicit MissingAppStateKeyError(const std::string& msg) : WaError(msg, 404) {}
};

struct ChatMutation {
  proto::SyncActionData syncAction;
  std::vector<std::string> index;
};
// ChatMutationMap: index JSON -> mutation, iterated in insertion order.
class ChatMutationMap {
 public:
  void set(const std::string& key, ChatMutation m);
  void merge(const ChatMutationMap& other);
  template <class F>
  void forEach(F&& f) const {
    for (const auto& k : order_) f(items_.at(k));
  }
  size_t size() const { return order_.size(); }

 private:
  std::vector<std::string> order_;
  std::map<std::string, ChatMutation> items_;
};

struct WAPatchCreate {
  proto::SyncActionValue syncAction;
  std::vector<std::string> index;
  WAPatchName type;
  int apiVersion = 0;
  proto::SyncdMutation_SyncdOperation operation = proto::SyncdMutation_SyncdOperation_SET;
};

struct EncodedPatch {
  proto::SyncdPatch patch;
  LTHashState state;
};
[[nodiscard]] EncodedPatch encodeSyncdPatch(const WAPatchCreate& create, const std::string& myAppStateKeyId,
                                            const LTHashState& state, const AppStateKeyFetcher& getKey);

struct LtHashResult {
  Bytes hash;
  std::map<std::string, Bytes> indexValueMap;
};
using OnMutation = std::function<void(const ChatMutation&)>;
[[nodiscard]] LtHashResult decodeSyncdMutations(const std::vector<proto::SyncdMutation>& mutations,
                                                const LTHashState& initial, const AppStateKeyFetcher& getKey,
                                                const OnMutation& onMutation, bool validateMacs);
[[nodiscard]] LtHashResult decodeSyncdPatch(const proto::SyncdPatch& patch, const WAPatchName& name,
                                            const LTHashState& initial, const AppStateKeyFetcher& getKey,
                                            const OnMutation& onMutation, bool validateMacs);

struct DecodedAppState {
  LTHashState state;
  ChatMutationMap mutationMap;
};
[[nodiscard]] DecodedAppState decodeSyncdSnapshot(const WAPatchName& name, const proto::SyncdSnapshot& snapshot,
                                                  const AppStateKeyFetcher& getKey,
                                                  std::optional<int64_t> minimumVersion, bool validateMacs = true);
// Downloads an external blob (snapshots, large patches) -> decrypted bytes.
using BlobDownloader = std::function<Bytes(const proto::ExternalBlobReference&)>;
[[nodiscard]] DecodedAppState decodePatches(const WAPatchName& name, std::vector<proto::SyncdPatch> patches,
                                            const LTHashState& initial, const AppStateKeyFetcher& getKey,
                                            const BlobDownloader& download, std::optional<int64_t> minimumVersion,
                                            bool validateMacs = true);

struct CollectionPatches {
  WAPatchName name;
  std::vector<proto::SyncdPatch> patches;
  bool hasMorePatches = false;
  std::optional<proto::SyncdSnapshot> snapshot;
};
// The collections of a w:sync:app:state reply, in reply order.
[[nodiscard]] std::vector<CollectionPatches> extractSyncdPatches(const binary::BinaryNode& result,
                                                                 const BlobDownloader& download);

// ---- chat modifications (Types/Chat.ts ChatModification) ----
struct LastMessage {  // an entry of LastMessageList
  WAMessageKey key;
  int64_t messageTimestamp = 0;
};
struct ChatModification {
  std::optional<int64_t> mute;  // mute until (ms); 0 = unmute
  std::optional<bool> archive;
  std::optional<bool> markRead;
  struct DeleteForMe {
    WAMessageKey key;
    int64_t timestamp = 0;
    bool deleteMedia = false;
  };
  std::optional<DeleteForMe> deleteForMe;
  bool clear = false;
  std::optional<bool> pin;
  // contact: set = add/edit, set to nullopt inside = remove
  std::optional<std::optional<proto::SyncActionValue_ContactAction>> contact;
  std::optional<proto::SyncActionValue_PrivacySettingDisableLinkPreviewsAction> disableLinkPreviews;
  struct Star {
    std::vector<std::pair<std::string, bool>> messages;  // {id, fromMe}
    bool star = false;
  };
  std::optional<Star> star;
  bool deleteChat = false;  // 'delete'
  std::optional<std::string> pushNameSetting;
  struct QuickReply {
    std::string timestamp;  // "" = now
    std::string shortcut, message;
    bool deleted = false;
  };
  std::optional<QuickReply> quickReply;
  struct Label {
    std::string id, name;
    int color = 0;
    std::optional<int> predefinedId;
    bool deleted = false;
  };
  std::optional<Label> addLabel;
  std::optional<std::string> addChatLabel, removeChatLabel;               // label id
  std::optional<std::pair<std::string, std::string>> addMessageLabel;     // {messageId, labelId}
  std::optional<std::pair<std::string, std::string>> removeMessageLabel;  // {messageId, labelId}
  // lastMessages (archive/markRead/clear/delete): newest first
  std::vector<LastMessage> lastMessages;
};
[[nodiscard]] WAPatchCreate chatModificationToAppPatch(const ChatModification& mod, const std::string& jid);

// processSyncAction: a decoded mutation -> events. `initialSync` suppresses
// some updates like Baileys; `updateCreds` receives creds changes.
struct SyncActionContext {
  EventEmitter* ev = nullptr;
  std::optional<std::string> meName;
  bool isInitialSync = false;
  bool unarchiveChats = false;  // account setting (initial sync only)
  std::function<void(const std::function<void(auth::AuthCreds&)>&)> updateCreds;
};
void processSyncAction(const ChatMutation& mutation, SyncActionContext& ctx);

// sync-action-utils.ts processContactAction
[[nodiscard]] std::vector<Contact> contactsFromContactAction(const proto::SyncActionValue_ContactAction& action,
                                                             const std::string& id);

}  // namespace wa::utils
