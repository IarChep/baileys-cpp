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
[[nodiscard]] Bytes writeRandomPadMax16(const Bytes& msg);
[[nodiscard]] Bytes unpadRandomMax16(const Bytes& padded);           // throws on bad padding
[[nodiscard]] Bytes encodeWAMessage(const proto::Message& message);  // encode + random pad
[[nodiscard]] std::string getKeyAuthor(const WAMessageKey& key, const std::string& meId = "me");
[[nodiscard]] int64_t unixTimestampSeconds();
[[nodiscard]] int64_t unixTimestampMs();
// Receipt type -> message status: undefined -> DELIVERY_ACK, sender -> SERVER_ACK,
// read/read-self -> READ, played -> PLAYED; nullopt for unknown types.
[[nodiscard]] std::optional<proto::WebMessageInfo_Status> getStatusFromReceiptType(
    const std::optional<std::string>& type);
[[nodiscard]] std::string getCallStatusFromNode(const binary::BinaryNode& node);

// messages.ts
// Unwraps ephemeral / view-once / edited / ... wrappers (max 5 levels).
[[nodiscard]] const proto::Message* normalizeMessageContent(const proto::Message* content);
// The first content field ("conversation" or "*Message*", except
// senderKeyDistributionMessage), as its JSON name; "" if none.
[[nodiscard]] std::string getContentType(const proto::Message* content);
struct KeysByChat {
  std::string jid;
  std::string participant;
  std::vector<std::string> messageIds;
};
[[nodiscard]] std::vector<KeysByChat> aggregateMessageKeysNotFromMe(const std::vector<WAMessageKey>& keys);

// history.ts: the historySyncNotification inside `message`, if any.
[[nodiscard]] const proto::Message_HistorySyncNotification* getHistoryMsg(const proto::Message* message);

}  // namespace wa::utils
