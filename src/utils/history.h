#pragma once
#include <functional>
#include <map>

#include "WAProto.pb.h"
#include "types/events.h"
#include "utils/media.h"

// Port of Baileys/src/Utils/history.ts.
namespace wa::utils {

struct HistoryData {
  std::vector<Chat> chats;  // each keeps only its most recent message
  std::vector<Contact> contacts;
  std::vector<WAMessage> messages;
  std::vector<std::pair<std::string, std::string>> lidPnMappings;  // {lid, pn}
  std::vector<proto::PastParticipants> pastParticipants;
  std::optional<int> syncType;
  std::optional<uint32_t> progress;
  // Chat.lastMessageRecvTimestamp (not a proto field): chat id -> seconds
  std::map<std::string, int64_t> lastMessageRecvTimestamps;
};
[[nodiscard]] HistoryData processHistoryMessage(const proto::HistorySync& item);
[[nodiscard]] HistoryData processHistoryMessage(proto::HistorySync&& item);  // moves the messages out

// zlib inflate (zlib container, as WhatsApp compresses history payloads)
[[nodiscard]] Bytes inflateZlib(const Bytes& data);

// Downloads ('md-msg-hist') + inflates + decodes a HistorySync blob.
[[nodiscard]] proto::HistorySync downloadHistory(const proto::Message_HistorySyncNotification& msg,
                                                 const MediaDownloadOptions& opts = {});
// The inline bootstrap payload if present, else the download.
[[nodiscard]] HistoryData downloadAndProcessHistorySyncNotification(const proto::Message_HistorySyncNotification& msg,
                                                                    const MediaDownloadOptions& opts = {});

}  // namespace wa::utils
