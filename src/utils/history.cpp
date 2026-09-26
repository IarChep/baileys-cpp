#include "utils/history.h"

#include <zlib.h>

#include "binary/jid.h"
#include "wa_error.h"

namespace wa::utils {

using namespace binary;

namespace {
// history.ts extractPnFromMessages: a PN from receipts of our own messages
std::string extractPnFromMessages(const proto::Conversation& chat) {
  for (const auto& item : chat.messages()) {
    const auto& m = item.message();
    if (!m.key().fromme() || m.userreceipt_size() == 0) continue;
    const std::string& jid = m.userreceipt(0).userjid();
    if (!jid.empty() && (isPnUser(jid) || isHostedPnUser(jid))) return jid;
  }
  return "";
}
}  // namespace

HistoryData processHistoryMessage(const proto::HistorySync& item) {
  return processHistoryMessage(proto::HistorySync(item));
}

HistoryData processHistoryMessage(proto::HistorySync&& item) {
  HistoryData out;
  for (const auto& m : item.phonenumbertolidmappings())
    if (!m.lidjid().empty() && !m.pnjid().empty()) out.lidPnMappings.emplace_back(m.lidjid(), m.pnjid());

  switch (item.synctype()) {
    case proto::HistorySync_HistorySyncType_INITIAL_BOOTSTRAP:
    case proto::HistorySync_HistorySyncType_RECENT:
    case proto::HistorySync_HistorySyncType_FULL:
    case proto::HistorySync_HistorySyncType_ON_DEMAND:
      for (proto::Conversation& conv : *item.mutable_conversations()) {
        Contact contact;
        contact.id = conv.id();
        const std::string name = !conv.displayname().empty() ? conv.displayname()
                                 : !conv.name().empty()      ? conv.name()
                                                             : conv.username();
        if (!name.empty()) contact.name = name;
        if (!conv.username().empty()) contact.username = conv.username();
        const std::string lid = !conv.lidjid().empty() ? conv.lidjid() : conv.accountlid();
        if (!lid.empty()) contact.lid = lid;
        if (!conv.pnjid().empty()) contact.phoneNumber = conv.pnjid();
        out.contacts.push_back(std::move(contact));

        const std::string chatId = conv.id();
        const bool isLid = isLidUser(chatId) || isHostedLidUser(chatId);
        const bool isPn = isPnUser(chatId) || isHostedPnUser(chatId);
        if (isLid && !conv.pnjid().empty()) out.lidPnMappings.emplace_back(chatId, conv.pnjid());
        else if (isPn && !conv.lidjid().empty()) out.lidPnMappings.emplace_back(conv.lidjid(), chatId);
        else if (isLid && conv.pnjid().empty()) {
          const std::string pn = extractPnFromMessages(conv);
          if (!pn.empty()) out.lidPnMappings.emplace_back(chatId, pn);
        }

        // the chat keeps its first message only; the others move to out.messages
        google::protobuf::RepeatedPtrField<proto::HistorySyncMsg> messages;
        messages.Swap(conv.mutable_messages());
        Chat chat = std::move(conv);
        bool haveRecv = false;
        for (proto::HistorySyncMsg& msgItem : messages) {
          if (chat.messages_size() == 0) *chat.add_messages()->mutable_message() = msgItem.message();
          WAMessage message = WAMessage::fromProto(std::move(*msgItem.mutable_message()));
          if (!message.key.fromMe && !haveRecv) {
            out.lastMessageRecvTimestamps[chatId] = static_cast<int64_t>(message.info.messagetimestamp());
            haveRecv = true;
          }
          const int stub = message.info.messagestubtype();
          if ((stub == proto::WebMessageInfo_StubType_BIZ_PRIVACY_MODE_TO_BSP ||
               stub == proto::WebMessageInfo_StubType_BIZ_PRIVACY_MODE_TO_FB) &&
              message.info.messagestubparameters_size() && !message.info.messagestubparameters(0).empty()) {
            Contact biz;
            biz.id = !message.key.participant.empty() ? message.key.participant : message.key.remoteJid;
            biz.verifiedName = message.info.messagestubparameters(0);
            out.contacts.push_back(biz);
          }
          out.messages.push_back(std::move(message));
        }
        out.chats.push_back(std::move(chat));
      }
      break;
    case proto::HistorySync_HistorySyncType_PUSH_NAME:
      for (const auto& p : item.pushnames()) {
        Contact c;
        c.id = p.id();
        c.notify = p.pushname();
        out.contacts.push_back(c);
      }
      break;
    default: break;
  }
  out.pastParticipants.assign(item.pastparticipants().begin(), item.pastparticipants().end());
  if (item.has_synctype()) out.syncType = item.synctype();
  if (item.has_progress()) out.progress = item.progress();
  return out;
}

Bytes inflateZlib(const Bytes& data) {
  z_stream zs{};
  if (inflateInit(&zs) != Z_OK) throw WaError("inflateInit failed");
  zs.next_in = const_cast<Bytef*>(data.data());
  zs.avail_in = static_cast<uInt>(data.size());
  Bytes out;
  uint8_t buf[64 * 1024];
  int rc;
  do {
    zs.next_out = buf;
    zs.avail_out = sizeof(buf);
    rc = inflate(&zs, Z_NO_FLUSH);
    if (rc != Z_OK && rc != Z_STREAM_END) {
      inflateEnd(&zs);
      throw WaError("history inflate failed");
    }
    out.insert(out.end(), buf, buf + (sizeof(buf) - zs.avail_out));
  } while (rc != Z_STREAM_END && (zs.avail_in > 0 || zs.avail_out == 0));
  inflateEnd(&zs);
  if (rc != Z_STREAM_END) throw WaError("history payload truncated");
  return out;
}

namespace {
proto::HistorySync decodeHistory(const Bytes& compressed) {
  const Bytes raw = inflateZlib(compressed);
  proto::HistorySync h;
  if (!h.ParseFromArray(raw.data(), static_cast<int>(raw.size()))) throw WaError("invalid HistorySync");
  return h;
}
}  // namespace

proto::HistorySync downloadHistory(const proto::Message_HistorySyncNotification& msg,
                                   const MediaDownloadOptions& opts) {
  DownloadableMessage d;
  d.mediaKey = Bytes(msg.mediakey().begin(), msg.mediakey().end());
  d.directPath = msg.directpath();
  return decodeHistory(downloadContentFromMessage(d, "md-msg-hist", opts));
}

HistoryData downloadAndProcessHistorySyncNotification(const proto::Message_HistorySyncNotification& msg,
                                                      const MediaDownloadOptions& opts) {
  if (!msg.initialhistbootstrapinlinepayload().empty()) {
    const std::string& p = msg.initialhistbootstrapinlinepayload();
    return processHistoryMessage(decodeHistory(Bytes(p.begin(), p.end())));
  }
  return processHistoryMessage(downloadHistory(msg, opts));
}

}  // namespace wa::utils
