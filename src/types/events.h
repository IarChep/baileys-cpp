#pragma once
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "WAProto.pb.h"
#include "common.h"
#include "types/contact.h"
#include "types/message.h"

// Types/Events.ts BaileysEventMap: one struct per event, emitted on
// `sock.ev` (see events.h). connection.update / creds.update live in
// socket/socket.h.
namespace wa {

// Chat = proto.IConversation (+ lastMessageRecvTimestamp). Updates carry only
// the fields that changed.
using Chat = proto::Conversation;

// 'messages.upsert'
struct MessagesUpsert {
  std::vector<WAMessage> messages;
  MessageUpsertType type;  // "append" | "notify"
  std::optional<std::string> requestId;
};
// 'messages.update'
struct MessagesUpdate {
  std::vector<WAMessageUpdate> updates;
};
// 'messages.delete'
struct MessagesDelete {
  std::vector<WAMessageKey> keys;
  std::optional<std::string> jid;  // set with all=true: every message in the chat
  bool all = false;
};
// 'messages.reaction'
struct MessagesReaction {
  std::vector<MessageReaction> reactions;
};
// 'message-receipt.update'
struct MessageReceiptUpdate {
  std::vector<MessageUserReceiptUpdate> updates;
};
// 'messages.media-update'
struct MessagesMediaUpdate {
  struct Item {
    WAMessageKey key;
    std::optional<Bytes> ciphertext, iv;  // encrypted MediaRetryNotification
    std::optional<std::string> error;
    int errorCode = 0;
  };
  std::vector<Item> items;
};

// 'chats.upsert' / 'chats.update' / 'chats.delete'
struct ChatsUpsert {
  std::vector<Chat> chats;
};
struct BufferedEventData;  // utils/event_buffer.h
// The Baileys-only parts of a chats.update entry (ChatUpdate).
struct ChatUpdateExtras {
  // unreadCount: null -- clears a "marked unread" (-1) count while buffering
  bool unreadCountNull = false;
  // Initial app-state sync: whether the update applies, judged against the
  // buffered history (true / false = drop / nullopt = not decided yet).
  std::function<std::optional<bool>(const BufferedEventData&)> conditional;
};
struct ChatsUpdate {
  std::vector<Chat> updates;
  std::vector<ChatUpdateExtras> extras;  // empty, or one per update
};
struct ChatsDelete {
  std::vector<std::string> ids;
};

// 'contacts.upsert' / 'contacts.update'
struct ContactsUpsert {
  std::vector<Contact> contacts;
};
struct ContactsUpdate {
  std::vector<Contact> updates;
};

// 'groups.upsert' / 'groups.update'
struct GroupsUpsert {
  std::vector<GroupMetadata> groups;
};
struct GroupsUpdate {
  std::vector<GroupMetadata> updates;  // only the set fields changed
};
// 'group-participants.update'
struct GroupParticipantsUpdate {
  std::string id;
  std::string author;
  std::string authorPn;
  std::string authorUsername;
  std::vector<GroupParticipant> participants;
  std::string action;  // add | remove | promote | demote | modify
};
// 'group.join-request'
struct GroupJoinRequest {
  std::string id;
  std::string author;
  std::string authorPn;
  std::string authorUsername;
  std::string participant;
  std::string participantPn;
  std::string action;  // created | revoked | rejected
  std::string method;  // invite_link | linked_group_join | non_admin_add | ""
};
// 'group.member-tag.update'
struct GroupMemberTagUpdate {
  std::string groupId;
  std::string participant;
  std::string participantAlt;
  std::string label;
  std::optional<int64_t> messageTimestamp;
};

// 'blocklist.set' / 'blocklist.update'
struct BlocklistSet {
  std::vector<std::string> blocklist;
};
struct BlocklistUpdate {
  std::vector<std::string> blocklist;
  std::string type;  // add | remove
};

// 'call'
struct CallUpdate {
  std::vector<WACallEvent> calls;
};

// 'lid-mapping.update'
struct LidMappingUpdate {
  std::string lid;
  std::string pn;
};

// newsletter events
struct NewsletterReaction {
  std::string id;
  std::string serverId;
  std::optional<std::string> code;
  std::optional<int> count;
  std::optional<bool> removed;
};
struct NewsletterView {
  std::string id;
  std::string serverId;
  int64_t count = 0;
};
struct NewsletterParticipantsUpdate {
  std::string id;
  std::string author;
  std::string user;
  std::string newRole;
  std::string action;
};
struct NewsletterSettingsUpdate {
  std::string id;
  std::string updateJson;  // the `update` object as JSON
};

// 'messaging-history.set': a history sync chunk
struct MessagingHistorySet {
  std::vector<Chat> chats;
  std::vector<Contact> contacts;
  std::vector<WAMessage> messages;
  std::vector<std::pair<std::string, std::string>> lidPnMappings;  // {lid, pn}
  std::vector<proto::PastParticipants> pastParticipants;
  std::optional<bool> isLatest;
  std::optional<uint32_t> progress;
  std::optional<int> syncType;  // proto::HistorySync_HistorySyncType
  std::optional<uint32_t> chunkOrder;
  std::optional<std::string> peerDataRequestSessionId;
  // Chat.lastMessageRecvTimestamp (not a proto field): chat id -> seconds
  std::map<std::string, int64_t> lastMessageRecvTimestamps;
};
// 'messaging-history.status'
struct MessagingHistoryStatus {
  int syncType = 0;
  std::string status;  // complete | paused
  bool isExplicit = false;
};

// 'presence.update'
struct PresenceData {
  std::string lastKnownPresence;  // unavailable | available | composing | recording | paused
  std::optional<int64_t> lastSeen;
  std::optional<int> groupOnlineCount;
};
struct PresenceUpdate {
  std::string id;
  std::map<std::string, PresenceData> presences;  // participant -> presence
};

// 'chats.lock'
struct ChatsLock {
  std::string id;
  bool locked = false;
};
// 'settings.update': setting name + value (proto settings as protobufjs JSON,
// locale as a JSON string)
struct SettingsUpdate {
  std::string setting;
  std::string valueJson;
};
// A favorite (or recent) sticker set on another device (app state
// StickerAction); action nullopt: removed. Not in Baileys (it drops them).
struct StickerActionUpdate {
  std::vector<std::string> index;  // the mutation's index, e.g. {"favoriteSticker", <hash>}
  std::optional<proto::SyncActionValue_StickerAction> action;
};
// 'labels.edit'
struct LabelsEdit {
  std::string id;
  std::string name;
  int color = 0;
  bool deleted = false;
  std::optional<std::string> predefinedId;
};
// 'labels.association'
struct LabelsAssociation {
  std::string type;             // add | remove
  std::string associationType;  // label_jid | label_message
  std::string chatId;
  std::string messageId;
  std::string labelId;
};

// 'message-capping.update' (NewChatMessageCapInfo as JSON)
struct MessageCappingUpdate {
  std::string json;
};

}  // namespace wa
