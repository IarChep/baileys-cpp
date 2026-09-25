#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "WAProto.pb.h"
#include "binary/node.h"
#include "common.h"
#include "types/message.h"

// Ports of the small helpers in Baileys Utils/generics.ts, Utils/messages.ts
// and Utils/history.ts that the message pipeline needs.
namespace wa::utils {

// generics.ts
Bytes writeRandomPadMax16(const Bytes& msg);
Bytes unpadRandomMax16(const Bytes& e);  // throws on bad padding
Bytes encodeWAMessage(const proto::Message& message);  // encode + random pad
std::string getKeyAuthor(const WAMessageKey& key, const std::string& meId = "me");
int64_t unixTimestampSeconds();
int64_t unixTimestampMs();
// Receipt type -> message status: undefined -> DELIVERY_ACK, sender -> SERVER_ACK,
// read/read-self -> READ, played -> PLAYED; nullopt for unknown types.
std::optional<proto::WebMessageInfo_Status> getStatusFromReceiptType(const std::optional<std::string>& type);
std::string getCallStatusFromNode(const binary::BinaryNode& node);

// messages.ts
// Unwraps ephemeral / view-once / edited / ... wrappers (max 5 levels).
const proto::Message* normalizeMessageContent(const proto::Message* content);
// The first content field ("conversation" or "*Message*", except
// senderKeyDistributionMessage), as its JSON name; "" if none.
std::string getContentType(const proto::Message* content);
struct KeysByChat {
  std::string jid;
  std::string participant;
  std::vector<std::string> messageIds;
};
std::vector<KeysByChat> aggregateMessageKeysNotFromMe(const std::vector<WAMessageKey>& keys);

// history.ts: the historySyncNotification inside `message`, if any.
const proto::Message_HistorySyncNotification* getHistoryMsg(const proto::Message* message);

}  // namespace wa::utils
