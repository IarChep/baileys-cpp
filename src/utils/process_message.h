#pragma once
#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "auth/creds.h"
#include "auth/keys.h"
#include "events.h"
#include "signal/repository.h"
#include "types/events.h"
#include "types/message.h"
#include "utils/cache_store.h"

// Port of Baileys/src/Utils/process-message.ts.
namespace wa::utils {

// placeholderResendCache: message id -> the original message data (or nullopt
// for Baileys' `true`).
using PlaceholderResendCache = CacheStore<std::optional<WAMessage>>;

void cleanMessage(WAMessage& message, const std::string& meId, const std::string& meLid);
bool isRealMessage(const WAMessage& message);
bool shouldIncrementChatUnread(const WAMessage& message);
// The chat of a key: the remoteJid, or the participant for a broadcast list.
std::string getChatId(const WAMessageKey& key);

struct PollContext {
  std::string pollCreatorJid;
  std::string pollMsgId;
  Bytes pollEncKey;
  std::string voterJid;
};
proto::Message_PollVoteMessage decryptPollVote(const proto::Message_PollEncValue& vote, const PollContext& ctx);

struct EventContext {
  std::string eventCreatorJid;
  std::string eventMsgId;
  Bytes eventEncKey;
  std::string responderJid;
};
proto::Message_EventResponseMessage decryptEventResponse(const proto::Message_EncEventResponseMessage& resp,
                                                         const EventContext& ctx);

struct ProcessMessageContext {
  bool shouldProcessHistoryMsg = false;
  std::shared_ptr<const auth::AuthCreds> creds;  // snapshot (required)
  auth::TransactionalKeyStore* keyStore = nullptr;
  signal::SignalRepository* signalRepository = nullptr;
  EventEmitter* ev = nullptr;
  PlaceholderResendCache* placeholderResendCache = nullptr;
  // creds.update: mutate the socket's creds and persist them.
  std::function<void(const std::function<void(auth::AuthCreds&)>&)> updateCreds;
  // SocketConfig.getMessage
  std::function<std::optional<proto::Message>(const WAMessageKey&)> getMessage;
  // Downloads + processes a history sync notification and emits
  // messaging-history.set (chats layer, M4). Unset: history is skipped.
  // isLatest: no history was processed before this one (creds snapshot).
  std::function<void(const proto::Message_HistorySyncNotification&, const WAMessage&, bool isLatest)>
      processHistorySync;
};

void processMessage(const WAMessage& message, ProcessMessageContext& ctx);

}  // namespace wa::utils
