#include "socket/chats.h"

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "logger.h"
#include "utils/generics.h"

namespace wa::socket {

using binary::BinaryNode;
using binary::node;
using binary::S_WHATSAPP_NET;

ChatsSocket::ChatsSocket(auth::Config cfg, auth::AuthState& auth)
    : WASocket(std::move(cfg), auth),
      placeholderResendCache_(std::chrono::hours(1)) {  // DEFAULT_CACHE_TTLS.MSG_RETRY
  ev.on<ConnectionUpdate>([this](const ConnectionUpdate& u) {
    if (u.connection == "open") {
      try {
        sendPresenceUpdate(config().markOnlineOnConnect ? "available" : "unavailable");
      } catch (const std::exception& e) {
        log::warn(std::string("presence update requests: ") + e.what());
      }
    }
  });
}

ChatsSocket::~ChatsSocket() { shutdown(); }

void ChatsSocket::upsertMessage(const WAMessage& msg, const MessageUpsertType& type) {
  ev.emit(MessagesUpsert{{msg}, type, std::nullopt});

  const auth::AuthCreds c = creds();
  const std::string meId = c.me ? c.me->id : "";
  if (msg.info.has_pushname() && !msg.info.pushname().empty()) {
    std::string jid = msg.key.fromMe ? meId : (!msg.key.participant.empty() ? msg.key.participant : msg.key.remoteJid);
    jid = binary::jidNormalizedUser(jid);
    if (!msg.key.fromMe) {
      Contact contact;
      contact.id = jid;
      contact.notify = msg.info.pushname();
      if (msg.info.has_verifiedbizname()) contact.verifiedName = msg.info.verifiedbizname();
      ev.emit(ContactsUpdate{{contact}});
    }
    if (msg.key.fromMe && c.me && c.me->name != msg.info.pushname()) {
      const std::string name = msg.info.pushname();
      updateCreds([&](auth::AuthCreds& cr) {
        if (cr.me) cr.me->name = name;
      });
    }
  }

  // History sync state machine and app-state sync: M4.
  const proto::Message_HistorySyncNotification* historyMsg =
      utils::getHistoryMsg(msg.hasMessage() ? &msg.message() : nullptr);

  utils::ProcessMessageContext ctx;
  ctx.shouldProcessHistoryMsg = historyMsg && processHistorySync_;
  ctx.creds = c;
  ctx.keyStore = &keys();
  ctx.signalRepository = &signalRepository();
  ctx.ev = &ev;
  ctx.placeholderResendCache = &placeholderResendCache_;
  ctx.updateCreds = [this](const std::function<void(auth::AuthCreds&)>& m) { updateCreds(m); };
  ctx.getMessage = config().getMessage;
  ctx.processHistorySync = processHistorySync_;
  utils::processMessage(msg, ctx);
}

void ChatsSocket::sendPresenceUpdate(const std::string& type, const std::string& toJid) {
  const std::optional<auth::Me> me = user();
  if (!me) return;
  if (type == "available" || type == "unavailable") {
    if (!me->name || me->name->empty()) {
      log::warn("no name present, ignoring presence update request...");
      return;
    }
    ev.emit(ConnectionUpdate{.isOnline = type == "available"});
    if (type == "available") sendUnifiedSession();
    std::string name = *me->name;
    std::erase(name, '@');
    sendNode(node("presence", {{"name", name}, {"type", type}}));
  } else {
    const bool isLid = binary::jidDecode(toJid).server == "lid";
    BinaryNode state = type == "recording" ? node("composing", {{"media", "audio"}}) : node(type);
    sendNode(node("chatstate", {{"from", isLid ? me->lid.value_or("") : me->id}, {"to", toJid}},
                  std::vector<BinaryNode>{state}));
  }
}

std::map<std::string, std::string> ChatsSocket::fetchPrivacySettings(bool force) {
  {
    std::lock_guard<std::mutex> lk(privacyMtx_);
    if (privacySettings_ && !force) return *privacySettings_;
  }
  BinaryNode r = query(node("iq", {{"xmlns", "privacy"}, {"to", S_WHATSAPP_NET}, {"type", "get"}},
                            std::vector<BinaryNode>{node("privacy")}));
  const auto& kids = binary::getAllChildren(r);
  std::map<std::string, std::string> settings =
      kids.empty() ? std::map<std::string, std::string>{} : binary::reduceToDictionary(kids[0], "category");
  std::lock_guard<std::mutex> lk(privacyMtx_);
  privacySettings_ = settings;
  return settings;
}

}  // namespace wa::socket
