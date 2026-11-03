#include "socket/messages_recv.h"

#include <cctype>
#include <charconv>
#include <map>
#include <thread>

#include "auth/prekeys.h"
#include "auth/validate_connection.h"
#include "binary/jid.h"
#include "binary/node_utils.h"
#include "common.h"
#include "json.h"
#include "logger.h"
#include "utils/decode_wa_message.h"
#include "utils/generics.h"
#include "utils/group_metadata.h"
#include "utils/media.h"
#include "utils/tc_token.h"

namespace wa::socket {

using namespace std::chrono_literals;
using binary::attr;
using binary::attrOr;
using binary::BinaryNode;
using binary::getChild;
using binary::getChildren;
using binary::kSWhatsAppNet;
using binary::node;
using namespace binary;  // jid helpers
using Stub = proto::WebMessageInfo_StubType;

namespace {
constexpr int64_t kPlaceholderMaxAgeSeconds = 14 * 24 * 60 * 60;  // Defaults
constexpr int64_t kStatusExpirySeconds = 24 * 60 * 60;

std::optional<std::string> optAttr(const BinaryNode& n, const char* k) {
  std::string v = attrOr(n, k);
  if (v.empty()) return std::nullopt;
  return v;
}

int64_t toInt(const std::string& s, int64_t fallback = 0) { return parseInt(s).value_or(fallback); }

std::string contentText(const BinaryNode& n) {
  if (auto* b = std::get_if<Bytes>(&n.content)) return std::string(b->begin(), b->end());
  if (auto* s = std::get_if<std::string>(&n.content)) return *s;
  return "";
}

std::string upper(std::string s) {
  for (char& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return s;
}
}  // namespace

// ============================================================== lifecycle

MessagesRecvSocket::MessagesRecvSocket(auth::Config cfg, auth::AuthState& auth)
    : MessagesSendSocket(std::move(cfg), auth),
      msgRetryCache_(config().msgRetryCounterCache ? config().msgRetryCounterCache
                                                   : utils::makeMemoryCacheStore<int>(utils::kMsgRetryTtl)),
      callOfferCache_(config().callOfferCache ? config().callOfferCache
                                              : utils::makeMemoryCacheStore<WACallEvent>(utils::kCallOfferTtl)),
      identityAssertDebounce_(5s) {
  for (const std::string& jid : utils::readTcTokenIndex(keys())) tcTokenKnownJids_.insert(jid);

  onNode("CB:message", [this](const BinaryNode& n) { processNode("message", n, &MessagesRecvSocket::handleMessage); });
  onNode("CB:call", [this](const BinaryNode& n) { processNode("call", n, &MessagesRecvSocket::handleCall); });
  onNode("CB:receipt", [this](const BinaryNode& n) { processNode("receipt", n, &MessagesRecvSocket::handleReceipt); });
  onNode("CB:notification",
         [this](const BinaryNode& n) { processNode("notification", n, &MessagesRecvSocket::handleNotification); });
  onNode("CB:ack,class:message", [this](const BinaryNode& n) {
    try {
      handleBadAck(n);
    } catch (const std::exception& e) {
      log::error(std::string("handling bad ack: ") + e.what());
    }
  });

  // missed call + group call notification messages
  ev.on<CallUpdate>([this](const CallUpdate& u) {
    if (u.calls.empty()) return;
    const WACallEvent& call = u.calls[0];
    if (!(call.status == "timeout" || (call.status == "offer" && call.isGroup.value_or(false)))) return;
    WAMessage msg;
    msg.key.remoteJid = call.chatId;
    msg.key.id = call.id;
    msg.key.fromMe = false;
    msg.info.set_messagetimestamp(call.dateMs / 1000);
    if (call.status == "timeout") {
      const bool video = call.isVideo.value_or(false);
      if (call.isGroup.value_or(false))
        msg.info.set_messagestubtype(video ? Stub::WebMessageInfo_StubType_CALL_MISSED_GROUP_VIDEO
                                           : Stub::WebMessageInfo_StubType_CALL_MISSED_GROUP_VOICE);
      else
        msg.info.set_messagestubtype(video ? Stub::WebMessageInfo_StubType_CALL_MISSED_VIDEO
                                           : Stub::WebMessageInfo_StubType_CALL_MISSED_VOICE);
    } else {
      msg.mutableMessage()->mutable_call()->set_callkey(call.id);
    }
    upsertMessage(msg, call.offline ? "append" : "notify");
  });

  ev.on<ConnectionUpdate>([this](const ConnectionUpdate& u) {
    if (u.isOnline) sendActiveReceipts_ = *u.isOnline;
    if (u.connection == "close") {
      bool pending = false;
      {
        std::lock_guard<std::mutex> lk(miscMtx_);
        if (tcTokenIndexTimer_) {
          cancelScheduled(*tcTokenIndexTimer_);
          tcTokenIndexTimer_.reset();
          pending = true;
        }
      }
      if (pending) {
        try {
          flushTcTokenIndex();
        } catch (const std::exception& e) {  // best effort
          log::debug(std::string("tc-token index not saved: ") + e.what());
        }
      }
      sendActiveReceipts_ = false;
    }
  });
}

MessagesRecvSocket::~MessagesRecvSocket() { shutdown(); }

// ============================================================== acks & retries

void MessagesRecvSocket::sendMessageAck(const BinaryNode& n, int errorCode) {
  const auto me = user();
  BinaryNode stanza = utils::buildAckStanza(n, errorCode, me ? me->id : "");
  log::debug("sent ack " + binary::toString(stanza));
  sendNode(stanza);
}

void MessagesRecvSocket::rejectCall(const std::string& callId, const std::string& callFrom) {
  const auto me = user();
  query(
      node("call", {{"from", me ? me->id : ""}, {"to", callFrom}},
           std::vector<BinaryNode>{node("reject", {{"call-id", callId}, {"call-creator", callFrom}, {"count", "0"}})}));
}

void MessagesRecvSocket::sendRetryRequest(const BinaryNode& n, bool forceIncludeKeys) {
  const auth::AuthCreds c = creds();
  if (!c.me) return;
  const utils::DecodedMessage decoded = utils::decodeMessageNode(n, c.me->id, c.me->lid.value_or(""));
  const WAMessageKey& msgKey = decoded.fullMessage.key;
  const std::string& msgId = msgKey.id;
  const std::string cacheKey = msgId + ":" + msgKey.participant;
  utils::MessageRetryManager* mgr = messageRetryManager();

  if (mgr) {
    if (mgr->hasExceededMaxRetries(msgId)) {
      log::debug("reached retry limit with new retry manager, clearing " + msgId);
      mgr->markRetryFailed(msgId);
      return;
    }
    msgRetryCache_->set(cacheKey, mgr->incrementRetryCount(msgId));
  } else {
    const int retryCount = msgRetryCache_->get(cacheKey).value_or(0);
    if (retryCount >= config().maxMsgRetryCount) {
      log::debug("reached retry limit, clearing " + msgId);
      msgRetryCache_->del(cacheKey);
      return;
    }
    msgRetryCache_->set(cacheKey, retryCount + 1);
  }
  const int retryCount = msgRetryCache_->get(cacheKey).value_or(1);
  const std::string fromJid = attrOr(n, "from");

  bool shouldRecreateSession = false;
  if (config().enableAutoSessionRecreation && mgr && retryCount > 1) {
    try {
      const std::string sessionId = orThrow(signalRepository().jidToSignalAddress(fromJid));
      const bool hasSession = signalRepository().validateSession(fromJid).exists;
      const auto decision = mgr->shouldRecreateSession(fromJid, hasSession);
      shouldRecreateSession = decision.recreate;
      if (shouldRecreateSession) {
        log::debug("recreating session for retry: " + fromJid + " (" + decision.reason + ")");
        orThrow(keys().setOne(auth::KeyType::Session, sessionId, std::nullopt));
        forceIncludeKeys = true;
      }
    } catch (const std::exception& e) {
      log::warn(std::string("failed to check session recreation: ") + e.what());
    }
  }

  if (retryCount <= 2) {
    if (mgr) {
      mgr->schedulePhoneRequest(msgId, [this, msgKey]() {
        try {
          requestPlaceholderResend(msgKey);
        } catch (const std::exception& e) {
          log::warn(std::string("failed to send scheduled phone request: ") + e.what());
        }
      });
    } else {
      requestPlaceholderResend(msgKey);
    }
  }

  const Bytes deviceIdentity = [&]() {
    proto::ADVSignedDeviceIdentity account;
    if (c.account && !account.ParseFromArray(c.account->data(), static_cast<int>(c.account->size())))
      log::warn("creds.account is not a valid ADVSignedDeviceIdentity");
    return auth::encodeSignedDeviceIdentity(account, true);
  }();

  orThrow(keys().transaction(
      [&]() {
        BinaryNode receipt = node("receipt", {{"id", msgId}, {"type", "retry"}, {"to", fromJid}});
        std::vector<BinaryNode> content{
            node("retry", {{"count", std::to_string(retryCount)},
                           {"id", attrOr(n, "id")},
                           {"t", attrOr(n, "t")},
                           {"v", "1"},
                           {"error", "0"}}),
            node("registration", {}, binary::encodeBigEndian(c.registrationId)),
        };
        if (auto r = optAttr(n, "recipient")) receipt.attrs["recipient"] = *r;
        if (auto p = optAttr(n, "participant")) receipt.attrs["participant"] = *p;

        if (retryCount > 1 || forceIncludeKeys || shouldRecreateSession) {
          auth::AuthState state{c, keysPtr()};
          auth::PreKeyUpdate update{};
          const auto preKeys = orThrow(auth::getNextPreKeys(state, 1, update));
          const auto& [keyId, key] = *preKeys.begin();
          content.push_back(node("keys", {},
                                 std::vector<BinaryNode>{
                                     node("type", {}, Bytes{5}),  // KEY_BUNDLE_TYPE
                                     node("identity", {}, c.signedIdentityKey.pub),
                                     auth::xmppPreKey(key, keyId),
                                     auth::xmppSignedPreKey(c.signedPreKey),
                                     node("device-identity", {}, deviceIdentity),
                                 }));
          updateCreds([&](auth::AuthCreds& cr) {
            cr.nextPreKeyId = update.nextPreKeyId;
            cr.firstUnuploadedPreKeyId = update.firstUnuploadedPreKeyId;
          });
        }
        receipt.content = std::move(content);
        sendNode(receipt);
        log::info("sent retry receipt for " + msgId + " (count " + std::to_string(retryCount) + ")");
      },
      c.me->id));
}

std::string MessagesRecvSocket::fetchMessageHistory(int count, const WAMessageKey& oldestMsgKey,
                                                    int64_t oldestMsgTimestamp) {
  if (!user()) throw WaError("Not authenticated", 401);
  proto::Message_PeerDataOperationRequestMessage pdo;
  auto* req = pdo.mutable_historysyncondemandrequest();
  req->set_chatjid(oldestMsgKey.remoteJid);
  req->set_oldestmsgfromme(oldestMsgKey.fromMe);
  req->set_oldestmsgid(oldestMsgKey.id);
  req->set_oldestmsgtimestampms(oldestMsgTimestamp);
  req->set_ondemandmsgcount(count);
  pdo.set_peerdataoperationrequesttype(proto::Message_PeerDataOperationRequestType_HISTORY_SYNC_ON_DEMAND);
  return sendPeerDataOperationMessage(pdo);
}

void MessagesRecvSocket::requestPlaceholderResend(const WAMessageKey& key, const std::optional<WAMessage>& msgData,
                                                  std::function<void(const std::string&)> onRequested) {
  if (!user()) throw WaError("Not authenticated", 401);
  if (placeholderResendCache().has(key.id)) {
    log::debug("already requested resend for " + key.id);
    return;
  }
  placeholderResendCache().set(key.id, msgData);

  schedule(2s, [this, key, onRequested = std::move(onRequested)]() {
    if (!placeholderResendCache().has(key.id)) {
      log::debug("message received while resend requested: " + key.id);
      return;
    }
    proto::Message_PeerDataOperationRequestMessage pdo;
    *pdo.add_placeholdermessageresendrequest()->mutable_messagekey() = key.toProto();
    pdo.set_peerdataoperationrequesttype(proto::Message_PeerDataOperationRequestType_PLACEHOLDER_MESSAGE_RESEND);
    schedule(8s, [this, id = key.id]() {
      if (placeholderResendCache().has(id)) {
        log::debug("PDO message without response after 8 seconds. Phone possibly offline: " + id);
        placeholderResendCache().del(id);
      }
    });
    try {
      const std::string requestId = sendPeerDataOperationMessage(pdo);
      if (onRequested) onRequested(requestId);
    } catch (const std::exception& e) {
      log::warn("failed to request placeholder resend for " + key.id + ": " + e.what());
    }
  });
}

bool MessagesRecvSocket::willSendMessageAgain(const std::string& id, const std::string& participant) {
  return msgRetryCache_->get(id + ":" + participant).value_or(0) < config().maxMsgRetryCount;
}

void MessagesRecvSocket::updateSendMessageAgainCount(const std::string& id, const std::string& participant) {
  const std::string k = id + ":" + participant;
  msgRetryCache_->set(k, msgRetryCache_->get(k).value_or(0) + 1);
}

void MessagesRecvSocket::sendMessagesAgain(const WAMessageKey& key, const std::vector<std::string>& ids,
                                           const BinaryNode& retryNode, const BinaryNode& receiptNode) {
  const std::string& remoteJid = key.remoteJid;
  const std::string participant = !key.participant.empty() ? key.participant : remoteJid;
  int retryCount = static_cast<int>(toInt(attrOr(retryNode, "count"), 1));
  if (retryCount == 0) retryCount = 1;
  const std::string msgId = ids.empty() ? "" : ids[0];
  utils::MessageRetryManager* mgr = messageRetryManager();

  std::vector<std::optional<proto::Message>> msgs;
  for (const std::string& id : ids) {
    std::optional<proto::Message> msg;
    if (mgr) {
      if (auto cached = mgr->getRecentMessage(remoteJid, id)) {
        msg = cached->message;
        mgr->markRetrySuccess(id);
      }
    }
    if (!msg && config().getMessage) {
      WAMessageKey k = key;
      k.id = id;
      msg = config().getMessage(k);
      if (msg && mgr) mgr->markRetrySuccess(id);
    }
    msgs.push_back(std::move(msg));
  }

  // the primary device asking: resend to all devices
  const bool sendToAll = jidDecode(participant).device == 0;
  const std::string sessionId = orThrow(signalRepository().jidToSignalAddress(participant));
  bool injectedFromBundle = false;

  if (auto bundle = signal::extractE2ESessionFromRetryReceipt(receiptNode)) {
    try {
      orThrow(signalRepository().injectE2ESession(participant, *bundle));
      injectedFromBundle = true;
    } catch (const std::exception& e) {
      log::warn("failed to inject session from retry receipt for " + participant + ": " + e.what());
    }
  }
  if (!injectedFromBundle) {
    if (auto regId = binary::getChildUInt(receiptNode, "registration", 4)) {
      auto info = orThrow(signalRepository().getSessionInfo(participant));
      if (info && info->registrationId != 0 && info->registrationId != *regId) {
        log::info("reg id mismatch on retry without bundle, deleting session " + participant);
        orThrow(keys().setOne(auth::KeyType::Session, sessionId, std::nullopt));
      }
    }
  }

  constexpr int kBaseKeyCheckRetry = 2;
  if (!msgId.empty() && mgr) {
    if (auto info = orThrow(signalRepository().getSessionInfo(participant))) {
      if (retryCount == kBaseKeyCheckRetry) {
        mgr->saveBaseKey(sessionId, msgId, info->baseKey);
      } else if (retryCount > kBaseKeyCheckRetry) {
        if (mgr->hasSameBaseKey(sessionId, msgId, info->baseKey)) {
          log::warn("base key collision on retry, forcing fresh session for " + participant);
          orThrow(keys().setOne(auth::KeyType::Session, sessionId, std::nullopt));
        }
        mgr->deleteBaseKey(sessionId, msgId);
      }
    }
  }

  if (config().enableAutoSessionRecreation && mgr && retryCount > 1 && !injectedFromBundle) {
    try {
      const bool hasSession = signalRepository().validateSession(participant).exists;
      if (mgr->shouldRecreateSession(participant, hasSession).recreate)
        orThrow(keys().setOne(auth::KeyType::Session, sessionId, std::nullopt));
    } catch (const std::exception& e) {
      log::warn(std::string("failed to check session recreation for outgoing retry: ") + e.what());
    }
  }

  if (!injectedFromBundle) assertSessions({participant}, true);
  if (isJidGroup(remoteJid)) orThrow(keys().setOne(auth::KeyType::SenderKeyMemory, remoteJid, std::nullopt));

  for (size_t i = 0; i < msgs.size(); i++) {
    if (ids[i].empty()) continue;
    if (msgs[i] && willSendMessageAgain(ids[i], participant)) {
      updateSendMessageAgainCount(ids[i], participant);
      MessageRelayOptions opts;
      opts.messageId = ids[i];
      if (sendToAll) opts.useUserDevicesCache = false;
      else opts.participant = std::make_pair(participant, static_cast<int>(toInt(attrOr(retryNode, "count"))));
      relayMessage(remoteJid, *msgs[i], opts);
    } else {
      log::debug("recv retry request, but message not available: " + ids[i]);
    }
  }
}

// ============================================================== dispatch

void MessagesRecvSocket::processNode(const char* type, const BinaryNode& n,
                                     void (MessagesRecvSocket::*exec)(const BinaryNode&)) {
  const std::string from = attrOr(n, "from");
  std::string ignoreJid = from;
  if (std::string_view(type) == "receipt" && !from.empty()) {
    const auto me = user();
    const bool isLid = from.find("lid") != std::string::npos;
    const std::string meJid = me ? (isLid ? me->lid.value_or("") : me->id) : "";
    const std::string who = attrOr(n, "participant").empty() ? from : attrOr(n, "participant");
    const bool isNodeFromMe = !meJid.empty() && areJidsSameUser(who, meJid);
    ignoreJid = !isNodeFromMe || isJidGroup(from) ? from : attrOr(n, "recipient");
  }
  if (!ignoreJid.empty() && ignoreJid != kSWhatsAppNet && config().shouldIgnoreJid &&
      config().shouldIgnoreJid(ignoreJid)) {
    sendMessageAck(n, std::string_view(type) == "message" ? utils::NackReason::UnhandledError : 0);
    return;
  }
  // Offline nodes are processed in order like the others: every handler runs
  // on the worker thread already (makeOfflineNodeProcessor's purpose). They
  // stay in the connect-time buffer; a live node is processed with its own
  // buffer + flush (processNodeWithBuffer).
  const bool isOffline = n.attrs.count("offline") > 0;
  if (!isOffline) ev.buffer();
  try {
    (this->*exec)(n);
  } catch (const std::exception& e) {
    log::error(std::string("error handling ") + type + ": " + e.what());
  }
  if (!isOffline) ev.flush();
}

// ============================================================== <message>

void MessagesRecvSocket::handleMessage(const BinaryNode& n) {
  if (const BinaryNode* enc = getChild(n, "enc"); enc && attrOr(*enc, "type") == "msmsg") {
    log::debug("ignored msmsg");
    sendMessageAck(n, utils::NackReason::MissingMessageSecret);
    return;
  }

  bool acked = false;
  try {
    const auto c = credsView();
    const std::string meId = c->me ? c->me->id : "";
    const std::string meLid = c->me ? c->me->lid.value_or("") : "";
    utils::DecodedMessage decoded = utils::decodeMessageNode(n, meId, meLid);
    WAMessage& msg = decoded.fullMessage;
    const std::string& category = decoded.fullMessage.category;
    signal::SignalRepository& repo = signalRepository();

    // store new mappings we didn't have before
    const std::string alt = !msg.key.participantAlt.empty() ? msg.key.participantAlt : msg.key.remoteJidAlt;
    if (!alt.empty()) {
      const std::string primaryJid = !msg.key.participant.empty() ? msg.key.participant : msg.key.remoteJid;
      if (jidDecode(alt).server == "lid") {
        if (!orThrow(repo.lidMapping().getPNForLID(alt))) {
          orThrow(repo.lidMapping().storeLIDPNMappings({{primaryJid, alt}}));
          orThrow(repo.migrateSession(primaryJid, alt));
        }
      } else {
        orThrow(repo.lidMapping().storeLIDPNMappings({{alt, primaryJid}}));
        orThrow(repo.migrateSession(alt, primaryJid));
      }
    }

    utils::decryptMessageNode(n, decoded, repo);
    utils::MessageRetryManager* mgr = messageRetryManager();
    if (!msg.key.remoteJid.empty() && !msg.key.id.empty() && msg.hasMessage() && mgr)
      mgr->addRecentMessage(msg.key.remoteJid, msg.key.id, msg.message());

    if (msg.info.messagestubtype() == Stub::WebMessageInfo_StubType_CIPHERTEXT && category != "peer") {
      const std::string p0 = msg.firstStubParameter();
      if (p0 == utils::kMissingKeysErrorText) {
        acked = true;
        sendMessageAck(n, utils::NackReason::ParsingError);
        return;
      }
      if (p0 == utils::kNoMessageFoundErrorText) {
        // arrived without content (e.g. CTWA ads): ask the phone for it
        const BinaryNode* unavailable = getChild(n, "unavailable");
        const std::string unavailableType = unavailable ? attrOr(*unavailable, "type") : "";
        if (unavailableType == "bot_unavailable_fanout" || unavailableType == "hosted_unavailable_fanout" ||
            unavailableType == "view_once_unavailable_fanout") {
          acked = true;
          sendMessageAck(n);
          return;
        }
        const int64_t age = utils::unixTimestampSeconds() - static_cast<int64_t>(msg.info.messagetimestamp());
        if (age > kPlaceholderMaxAgeSeconds) {
          acked = true;
          sendMessageAck(n);
          return;
        }
        WAMessageKey cleanKey;
        cleanKey.remoteJid = msg.key.remoteJid;
        cleanKey.fromMe = msg.key.fromMe;
        cleanKey.id = msg.key.id;
        cleanKey.participant = msg.key.participant;
        WAMessage msgData;
        msgData.key = msg.key;
        msgData.info.set_messagetimestamp(msg.info.messagetimestamp());
        if (msg.info.has_pushname()) msgData.info.set_pushname(msg.info.pushname());
        if (msg.info.has_participant()) msgData.info.set_participant(msg.info.participant());
        if (msg.info.has_verifiedbizname()) msgData.info.set_verifiedbizname(msg.info.verifiedbizname());
        try {
          requestPlaceholderResend(cleanKey, msgData, [this, key = msg.key](const std::string& requestId) {
            if (requestId.empty() || requestId == "RESOLVED") return;
            WAMessageUpdate u;
            u.key = key;
            u.update.add_messagestubparameters(utils::kNoMessageFoundErrorText);
            u.update.add_messagestubparameters(requestId);
            ev.emit(MessagesUpdate{{u}});
          });
        } catch (const std::exception& e) {
          log::warn(std::string("failed to request placeholder resend for unavailable message: ") + e.what());
        }
        acked = true;
        sendMessageAck(n);
        // fall through: the stub is upserted
      } else {
        if (isJidStatusBroadcast(msg.key.remoteJid)) {
          const int64_t age = utils::unixTimestampSeconds() - static_cast<int64_t>(msg.info.messagetimestamp());
          if (age > kStatusExpirySeconds) {
            acked = true;
            sendMessageAck(n);
            return;
          }
        }
        // WAWeb only retry-receipts here; the server sends PreKeyLow when needed.
        if (!isOpen()) {
          log::debug("Connection closed, skipping retry");
        } else {
          try {
            sendRetryRequest(n, getChild(n, "enc") == nullptr);
            if (config().retryRequestDelayMs > 0)
              std::this_thread::sleep_for(std::chrono::milliseconds(config().retryRequestDelayMs));
          } catch (const std::exception& e) {
            log::error(std::string("Failed to send retry: ") + e.what());
          }
        }
        acked = true;
        sendMessageAck(n, utils::NackReason::UnhandledError);
      }
    } else {
      if (mgr && !msg.key.id.empty()) mgr->cancelPendingPhoneRequest(msg.key.id);
      if (!isJidNewsletter(msg.key.remoteJid)) {
        std::string type;  // "" = delivered
        std::string participant = msg.key.participant;
        if (category == "peer") {
          type = "peer_msg";
        } else if (msg.key.fromMe) {
          type = "sender";
          if (isLidUser(msg.key.remoteJid) || isLidUser(msg.key.remoteJidAlt)) participant = decoded.author;
        } else if (!sendActiveReceipts_) {
          type = "inactive";
        }
        acked = true;
        sendReceipt(msg.key.remoteJid, participant, {msg.key.id}, type);
        if (utils::getHistoryMsg(msg.hasMessage() ? &msg.message() : nullptr))
          sendReceipt(jidNormalizedUser(msg.key.remoteJid), "", {msg.key.id}, "hist_sync");
      } else {
        acked = true;
        sendMessageAck(n);
      }
    }

    utils::cleanMessage(msg, meId, meLid);
    upsertMessage(msg, attr(n, "offline") ? "append" : "notify");
  } catch (const std::exception& e) {
    log::error("error in handling message: " + std::string(e.what()) + "\n" + binary::toString(n));
    if (!acked) {
      try {
        sendMessageAck(n, utils::NackReason::UnhandledError);
      } catch (const std::exception& ackError) {
        log::debug(std::string("nack not sent: ") + ackError.what());
      }
    }
  }
}

// ============================================================== <receipt>

void MessagesRecvSocket::handleReceipt(const BinaryNode& n) {
  try {
    const auto me = user();
    const std::string from = attrOr(n, "from");
    const std::string participantAttr = attrOr(n, "participant");
    const std::string recipient = attrOr(n, "recipient");
    const std::optional<std::string> type = attr(n, "type");
    const bool isLid = from.find("lid") != std::string::npos;
    const std::string meJid = me ? (isLid ? me->lid.value_or("") : me->id) : "";
    const bool isNodeFromMe =
        !meJid.empty() && areJidsSameUser(participantAttr.empty() ? from : participantAttr, meJid);
    const std::string remoteJid = !isNodeFromMe || isJidGroup(from) ? from : recipient;
    const bool fromMe = recipient.empty() || ((type == "retry" || type == "sender") && isNodeFromMe);

    WAMessageKey key;
    key.remoteJid = remoteJid;
    key.fromMe = fromMe;
    key.participant = participantAttr;

    std::vector<std::string> ids{attrOr(n, "id")};
    const auto& kids = binary::getAllChildren(n);
    if (!kids.empty())
      for (const BinaryNode* item : getChildren(kids[0], "item")) ids.push_back(attrOr(*item, "id"));

    const auto status = utils::getStatusFromReceiptType(type);
    if (status && (*status >= proto::WebMessageInfo_Status_SERVER_ACK || !isNodeFromMe)) {
      const int64_t t = toInt(attrOr(n, "t"));
      if (isJidGroup(remoteJid) || isJidStatusBroadcast(remoteJid)) {
        if (!participantAttr.empty()) {
          MessageReceiptUpdate u;
          for (const auto& id : ids) {
            MessageUserReceiptUpdate r;
            r.key = key;
            r.key.id = id;
            r.receipt.set_userjid(jidNormalizedUser(participantAttr));
            if (*status == proto::WebMessageInfo_Status_DELIVERY_ACK) r.receipt.set_receipttimestamp(t);
            else r.receipt.set_readtimestamp(t);
            u.updates.push_back(std::move(r));
          }
          ev.emit(u);
        }
      } else {
        MessagesUpdate u;
        for (const auto& id : ids) {
          WAMessageUpdate up;
          up.key = key;
          up.key.id = id;
          up.update.set_status(*status);
          up.update.set_messagetimestamp(static_cast<uint64_t>(t));
          u.updates.push_back(std::move(up));
        }
        ev.emit(u);
      }
    }

    if (type == "retry") {
      if (key.participant.empty()) key.participant = from;  // who is asking
      const BinaryNode* retryNode = getChild(n, "retry");
      if (!ids[0].empty() && !key.participant.empty() && willSendMessageAgain(ids[0], key.participant)) {
        if (key.fromMe) {
          try {
            updateSendMessageAgainCount(ids[0], key.participant);
            log::debug("recv retry request for " + ids[0]);
            sendMessagesAgain(key, ids, retryNode ? *retryNode : BinaryNode{}, n);
          } catch (const std::exception& e) {
            log::error(std::string("error in sending message again: ") + e.what());
          }
        } else {
          log::info("recv retry for not fromMe message " + ids[0]);
        }
      } else {
        log::info("will not send message again, as sent too many times: " + ids[0]);
      }
    }
  } catch (const std::exception& e) {
    log::error(std::string("error handling receipt: ") + e.what());
  }
  try {
    sendMessageAck(n);
  } catch (const std::exception& e) {
    log::error(std::string("failed to ack receipt: ") + e.what());
  }
}

// ============================================================== <notification>

void MessagesRecvSocket::handleNotification(const BinaryNode& n) {
  try {
    const std::string remoteJid = attrOr(n, "from");
    const auto me = user();
    WAMessage msg;
    // defaults; processNotification may override key fields
    const utils::AddressingContext ctx = utils::extractAddressingContext(n);
    const std::string participant = attrOr(n, "participant");
    msg.key.remoteJid = remoteJid;
    msg.key.fromMe = me && areJidsSameUser(participant.empty() ? remoteJid : participant, me->id);
    msg.key.participant = participant;
    msg.key.participantAlt = ctx.senderAlt;
    msg.key.participantUsername = attrOr(n, "participant_username");
    msg.key.addressingMode = ctx.addressingMode;
    msg.key.id = attrOr(n, "id");
    if (processNotification(n, msg)) {
      if (!msg.info.has_participant() && !participant.empty()) msg.info.set_participant(participant);
      msg.info.set_messagetimestamp(static_cast<uint64_t>(toInt(attrOr(n, "t"))));
      upsertMessage(msg, "append");
    }
  } catch (const std::exception& e) {
    log::error(std::string("error handling notification: ") + e.what());
  }
  try {
    sendMessageAck(n);
  } catch (const std::exception& e) {
    log::error(std::string("failed to ack notification: ") + e.what());
  }
}

bool MessagesRecvSocket::processNotification(const BinaryNode& n, WAMessage& msg) {
  const auto& kids = binary::getAllChildren(n);
  const BinaryNode* child = kids.empty() ? nullptr : &kids[0];
  const std::string nodeType = attrOr(n, "type");
  const std::string from = jidNormalizedUser(attrOr(n, "from"));
  bool produced = false;

  if (nodeType == "newsletter") {
    handleNewsletterNotification(n);
  } else if (nodeType == "mex") {
    handleMexNotification(n);
  } else if (nodeType == "w:gp2") {
    if (child) {
      handleGroupNotification(n, *child, msg);
      produced = msg.hasStub() || msg.hasMessage();
    }
  } else if (nodeType == "mediaretry") {
    const utils::MediaRetryUpdate u = utils::decodeMediaRetryNode(n);
    ev.emit(MessagesMediaUpdate{{{u.key, u.ciphertext, u.iv, u.error, u.errorCode}}});
  } else if (nodeType == "encrypt") {
    handleEncryptNotification(n);
  } else if (nodeType == "devices") {
    try {
      handleDevicesNotification(n);
    } catch (const std::exception& e) {
      log::error(std::string("failed to handle devices notification: ") + e.what());
    }
  } else if (nodeType == "server_sync") {
    if (const BinaryNode* update = getChild(n, "collection")) onServerSync(attrOr(*update, "name"));
  } else if (nodeType == "picture") {
    const BinaryNode* setPicture = getChild(n, "set");
    const BinaryNode* delPicture = getChild(n, "delete");
    Contact contact;
    contact.id = from;
    if (contact.id.empty()) {
      const BinaryNode* p = setPicture ? setPicture : delPicture;
      contact.id = p ? attrOr(*p, "hash") : "";
    }
    contact.imgUrl = setPicture ? "changed" : "removed";
    ev.emit(ContactsUpdate{{contact}});
    if (isJidGroup(from)) {
      const BinaryNode* p = setPicture ? setPicture : delPicture;
      msg.info.set_messagestubtype(Stub::WebMessageInfo_StubType_GROUP_CHANGE_ICON);
      if (setPicture) msg.info.add_messagestubparameters(attrOr(*setPicture, "id"));
      if (p && !attrOr(*p, "author").empty()) msg.info.set_participant(attrOr(*p, "author"));
      msg.key.participant = setPicture ? attrOr(*setPicture, "author") : "";
      produced = true;
    }
  } else if (nodeType == "account_sync") {
    if (child && child->tag == "disappearing_mode") {
      const int64_t duration = toInt(attrOr(*child, "duration"));
      const int64_t t = toInt(attrOr(*child, "t"));
      log::info("updated account disappearing mode: " + std::to_string(duration));
      updateCreds([&](auth::AuthCreds& c) {
        c.accountSettings.defaultDisappearingModeJson = "{\"ephemeralExpiration\":" + std::to_string(duration) +
                                                        ",\"ephemeralSettingTimestamp\":" + std::to_string(t) + "}";
      });
    } else if (child && child->tag == "blocklist") {
      for (const BinaryNode* item : getChildren(*child, "item"))
        ev.emit(BlocklistUpdate{{attrOr(*item, "jid")}, attrOr(*item, "action") == "block" ? "add" : "remove"});
    }
  } else if (nodeType == "link_code_companion_reg") {
    onLinkCodeCompanionReg(n);
  } else if (nodeType == "privacy_token") {
    handlePrivacyTokenNotification(n);
  }
  return produced;
}

void MessagesRecvSocket::onServerSync(const std::string& collection) {
  try {
    resyncAppState({collection}, false);
  } catch (const std::exception& e) {
    log::warn("failed to resync app state '" + collection + "': " + e.what());
  }
}

void MessagesRecvSocket::onLinkCodeCompanionReg(const BinaryNode& n) {
  const BinaryNode* reg = getChild(n, "link_code_companion_reg");
  auto required = [&](const char* tag) {
    std::optional<Bytes> b = reg ? binary::getChildBuffer(*reg, tag) : std::nullopt;
    if (!b) throw WaError("Invalid buffer", 400);
    return *b;
  };
  const Bytes ref = required("link_code_pairing_ref");
  const Bytes primaryIdentityPub = required("primary_identity_pub");
  const Bytes wrapped = required("link_code_pairing_wrapped_primary_ephemeral_pub");
  const auth::AuthCreds c = creds();
  const auth::CompanionFinish finish = auth::companionFinish(c, primaryIdentityPub, wrapped);
  updateCreds([&](auth::AuthCreds& cr) { cr.advSecretKey = finish.advSecretKey; });
  query(node("iq", {{"to", kSWhatsAppNet}, {"type", "set"}, {"id", generateMessageTag()}, {"xmlns", "md"}},
             std::vector<BinaryNode>{
                 node("link_code_companion_reg", {{"jid", c.me ? c.me->id : ""}, {"stage", "companion_finish"}},
                      std::vector<BinaryNode>{node("link_code_pairing_wrapped_key_bundle", {}, finish.wrappedKeyBundle),
                                              node("companion_identity_public", {}, c.signedIdentityKey.pub),
                                              node("link_code_pairing_ref", {}, ref)})}));
  updateCreds([](auth::AuthCreds& cr) { cr.registered = true; });
}

void MessagesRecvSocket::handleGroupNotification(const BinaryNode& fullNode, const BinaryNode& child, WAMessage& msg) {
  const std::string actingLid = attrOr(fullNode, "participant");
  const std::string actingPn = attrOr(fullNode, "participant_pn");
  const std::string actingUsername = attrOr(fullNode, "participant_username");
  const BinaryNode* firstParticipant = getChild(child, "participant");
  std::string affectedLid = firstParticipant ? attrOr(*firstParticipant, "jid") : "";
  if (affectedLid.empty()) affectedLid = actingLid;
  std::string affectedPn = firstParticipant ? attrOr(*firstParticipant, "phone_number") : "";
  if (affectedPn.empty()) affectedPn = actingPn;
  auto setStub = [&](Stub type, std::vector<std::string> params) {
    msg.info.set_messagestubtype(type);
    msg.info.clear_messagestubparameters();
    for (auto& p : params) msg.info.add_messagestubparameters(std::move(p));
  };
  auto lidPnJson = [](const std::string& lid, const std::string& pn) {
    json::Writer w;
    auto* o = w.object();
    w.set(o, "lid", w.str(lid));
    w.set(o, "pn", w.str(pn));
    return w.write(o);
  };
  const std::string& tag = child.tag;

  if (tag == "create") {
    GroupMetadata metadata = utils::extractGroupMetadata(child);
    setStub(Stub::WebMessageInfo_StubType_GROUP_CREATE, {metadata.subject.value_or("")});
    msg.key.participant = metadata.owner.value_or("");
    msg.key.participantAlt = metadata.ownerPn.value_or("");
    Chat chat;
    chat.set_id(metadata.id);
    chat.set_name(metadata.subject.value_or(""));
    if (metadata.creation) chat.set_conversationtimestamp(static_cast<uint64_t>(*metadata.creation));
    ev.emit(ChatsUpsert{{chat}});
    if (!actingLid.empty()) metadata.author = actingLid;
    if (!actingPn.empty()) metadata.authorPn = actingPn;
    if (!actingUsername.empty()) metadata.authorUsername = actingUsername;
    ev.emit(GroupsUpsert{{metadata}});
  } else if (tag == "ephemeral" || tag == "not_ephemeral") {
    auto* pm = msg.mutableMessage()->mutable_protocolmessage();
    pm->set_type(proto::Message_ProtocolMessage_Type_EPHEMERAL_SETTING);
    pm->set_ephemeralexpiration(static_cast<uint32_t>(toInt(attrOr(child, "expiration", "0"))));
  } else if (tag == "modify") {
    std::vector<std::string> oldNumbers;
    for (const BinaryNode* p : getChildren(child, "participant")) oldNumbers.push_back(attrOr(*p, "jid"));
    setStub(Stub::WebMessageInfo_StubType_GROUP_PARTICIPANT_CHANGE_NUMBER, oldNumbers);
  } else if (tag == "promote" || tag == "demote" || tag == "remove" || tag == "add" || tag == "leave") {
    proto::WebMessageInfo_StubType stubType = Stub::WebMessageInfo_StubType_UNKNOWN;
    if (!proto::WebMessageInfo_StubType_Parse("GROUP_PARTICIPANT_" + upper(tag), &stubType))
      stubType = Stub::WebMessageInfo_StubType_UNKNOWN;
    std::vector<GroupParticipant> participants;
    for (const BinaryNode* p : getChildren(child, "participant"))
      participants.push_back(utils::participantFromNode(*p));
    if (participants.size() == 1 && tag == "remove" &&
        (areJidsSameUser(participants[0].id, actingLid) || areJidsSameUser(participants[0].id, actingPn)))
      stubType = Stub::WebMessageInfo_StubType_GROUP_PARTICIPANT_LEAVE;  // removed themselves
    std::vector<std::string> params;
    for (const auto& p : participants) params.push_back(p.toJson());
    setStub(stubType, params);
  } else if (tag == "subject") {
    setStub(Stub::WebMessageInfo_StubType_GROUP_CHANGE_SUBJECT, {attrOr(child, "subject")});
  } else if (tag == "description") {
    const BinaryNode* body = getChild(child, "body");
    const std::string description = body ? contentText(*body) : "";
    setStub(Stub::WebMessageInfo_StubType_GROUP_CHANGE_DESCRIPTION,
            description.empty() ? std::vector<std::string>{} : std::vector<std::string>{description});
  } else if (tag == "announcement" || tag == "not_announcement") {
    setStub(Stub::WebMessageInfo_StubType_GROUP_CHANGE_ANNOUNCE, {tag == "announcement" ? "on" : "off"});
  } else if (tag == "locked" || tag == "unlocked") {
    setStub(Stub::WebMessageInfo_StubType_GROUP_CHANGE_RESTRICT, {tag == "locked" ? "on" : "off"});
  } else if (tag == "invite") {
    setStub(Stub::WebMessageInfo_StubType_GROUP_CHANGE_INVITE_LINK, {attrOr(child, "code")});
  } else if (tag == "member_add_mode") {
    const std::string mode = contentText(child);
    if (!mode.empty()) setStub(Stub::WebMessageInfo_StubType_GROUP_MEMBER_ADD_MODE, {mode});
  } else if (tag == "membership_approval_mode") {
    if (const BinaryNode* join = getChild(child, "group_join"))
      setStub(Stub::WebMessageInfo_StubType_GROUP_MEMBERSHIP_JOIN_APPROVAL_MODE, {attrOr(*join, "state")});
  } else if (tag == "created_membership_requests") {
    setStub(Stub::WebMessageInfo_StubType_GROUP_MEMBERSHIP_JOIN_APPROVAL_REQUEST_NON_ADMIN_ADD,
            {lidPnJson(affectedLid, affectedPn), "created", attrOr(child, "request_method")});
  } else if (tag == "revoked_membership_requests") {
    const bool isDenied = areJidsSameUser(affectedLid, actingLid);
    setStub(Stub::WebMessageInfo_StubType_GROUP_MEMBERSHIP_JOIN_APPROVAL_REQUEST_NON_ADMIN_ADD,
            {lidPnJson(affectedLid, affectedPn), isDenied ? "revoked" : "rejected"});
  }
}

void MessagesRecvSocket::handleDevicesNotification(const BinaryNode& n) {
  const auto& kids = binary::getAllChildren(n);
  const std::string from = jidNormalizedUser(attrOr(n, "from"));
  if (kids.empty()) {
    log::debug("devices notification missing child, skipping");
    return;
  }
  const BinaryNode& child = kids[0];
  const std::string& tag = child.tag;
  const auto devices = getChildren(child, "device");
  if (const auto me = user(); me && (areJidsSameUser(from, me->id) || areJidsSameUser(from, me->lid.value_or(""))))
    log::info("got my own devices");
  if (devices.empty()) return;

  struct Decoded {
    std::string jid;
    FullJid parts;
  };
  std::map<std::string, std::vector<Decoded>> byUser;
  for (const BinaryNode* d : devices) {
    const std::string jid = attrOr(*d, "jid");
    if (jid.empty()) continue;
    FullJid parts = jidDecode(jid);
    if (parts.server.empty()) continue;
    byUser[parts.user].push_back({jid, parts});
  }
  if (byUser.empty()) return;

  std::lock_guard<std::mutex> lk(devicesMtx_);
  for (auto& [u, entries] : byUser) {
    if (tag == "update") {
      userDevicesCache().del(u);
      continue;
    }
    if (tag == "remove") {
      std::vector<std::string> jids;
      for (const auto& e : entries) jids.push_back(e.jid);
      orThrow(signalRepository().deleteSession(jids));
    }
    std::vector<JidWithDevice> existing = userDevicesCache().get(u).value_or(std::vector<JidWithDevice>{});
    if (existing.empty()) continue;  // no baseline yet: USync will fetch the full list
    std::set<int> affected;
    for (const auto& e : entries) affected.insert(e.parts.device);
    std::vector<JidWithDevice> updated;
    for (const auto& d : existing)
      if (!affected.count(d.device)) updated.push_back(d);
    if (tag == "add") {
      for (const auto& e : entries) updated.push_back({e.parts.user, e.parts.device, e.parts.server});
    } else if (tag != "remove") {
      continue;
    }
    if (updated.empty()) userDevicesCache().del(u);
    else userDevicesCache().set(u, updated);
  }
}

void MessagesRecvSocket::handleEncryptNotification(const BinaryNode& n) {
  const std::string from = attrOr(n, "from");
  if (from == kSWhatsAppNet) {
    const std::string stanzaId = attrOr(n, "id");
    {
      std::lock_guard<std::mutex> lk(miscMtx_);
      if (!stanzaId.empty() && inFlightPreKeyLow_.count(stanzaId)) return;
    }
    const BinaryNode* countChild = getChild(n, "count");
    const int64_t count = countChild ? toInt(attrOr(*countChild, "value")) : 0;
    if (count < static_cast<int64_t>(kMinPreKeyCount)) {
      {
        std::lock_guard<std::mutex> lk(miscMtx_);
        if (!stanzaId.empty()) inFlightPreKeyLow_.insert(stanzaId);
      }
      try {
        uploadPreKeys();
      } catch (...) {
        std::lock_guard<std::mutex> lk(miscMtx_);
        inFlightPreKeyLow_.erase(stanzaId);
        throw;
      }
      std::lock_guard<std::mutex> lk(miscMtx_);
      inFlightPreKeyLow_.erase(stanzaId);
    }
    return;
  }

  // identity-change-handler.ts handleIdentityChange
  if (!getChild(n, "identity")) {
    log::info("unknown encrypt notification");
    return;
  }
  log::info("identity changed: " + from);
  if (jidDecode(from).device != 0) return;  // companion device
  const auto me = user();
  if (me && (areJidsSameUser(from, me->id) || (me->lid && areJidsSameUser(from, *me->lid)))) return;  // self primary
  if (identityAssertDebounce_.get(from)) return;
  identityAssertDebounce_.set(from, true);
  if (!signalRepository().validateSession(from).exists) return;
  if (!attrOr(n, "offline").empty()) return;  // skipped during offline processing
  try {
    assertSessions({from}, true);
  } catch (const std::exception& e) {
    log::warn("failed to assert sessions after identity change for " + from + ": " + e.what());
  }
}

void MessagesRecvSocket::handleNewsletterNotification(const BinaryNode& n) {
  const std::string from = attrOr(n, "from");
  const std::string author = attrOr(n, "participant");
  for (const BinaryNode& child : binary::getAllChildren(n)) {
    if (child.tag == "reaction") {
      NewsletterReaction r;
      r.id = from;
      r.serverId = attrOr(child, "message_id");
      r.code = binary::getChildString(child, "reaction");
      r.count = 1;
      ev.emit(r);
    } else if (child.tag == "view") {
      ev.emit(NewsletterView{from, attrOr(child, "message_id"), toInt(contentText(child), 0)});
    } else if (child.tag == "participant") {
      ev.emit(NewsletterParticipantsUpdate{from, author, attrOr(child, "jid"), attrOr(child, "role"),
                                           attrOr(child, "action")});
    } else if (child.tag == "update") {
      if (const BinaryNode* settings = getChild(child, "settings")) {
        json::Writer w;
        auto* o = w.object();
        if (const BinaryNode* name = getChild(*settings, "name"); name && !contentText(*name).empty())
          w.set(o, "name", w.str(contentText(*name)));
        if (const BinaryNode* d = getChild(*settings, "description"); d && !contentText(*d).empty())
          w.set(o, "description", w.str(contentText(*d)));
        ev.emit(NewsletterSettingsUpdate{from, w.write(o)});
      }
    } else if (child.tag == "message") {
      const BinaryNode* plaintext = getChild(child, "plaintext");
      const std::string content = plaintext ? contentText(*plaintext) : "";
      if (content.empty()) continue;
      try {
        WAMessage m;
        if (!m.mutableMessage()->ParseFromString(content)) throw std::runtime_error("invalid proto");
        m.key.remoteJid = from;
        m.key.id = attrOr(child, "message_id");
        if (m.key.id.empty()) m.key.id = attrOr(child, "server_id");
        m.key.fromMe = false;
        m.info.set_messagetimestamp(static_cast<uint64_t>(toInt(attrOr(child, "t"))));
        upsertMessage(m, "append");
      } catch (const std::exception& e) {
        log::error(std::string("Failed to decode plaintext newsletter message: ") + e.what());
      }
    } else {
      log::warn("Unknown newsletter notification child: " + child.tag);
    }
  }
}

void MessagesRecvSocket::handleMexNotification(const BinaryNode& n) {
  const BinaryNode* updateNode = getChild(n, "update");
  if (!updateNode) {
    handleLegacyMexNewsletterNotification(n);
    return;
  }
  const std::string opName = attrOr(*updateNode, "op_name");
  if (opName.empty()) {
    handleLegacyMexNewsletterNotification(n);
    return;
  }
  auto doc = json::Doc::parse(contentText(*updateNode));
  if (!doc) {
    log::error("failed to parse mex notification JSON for " + opName);
    return;
  }
  yyjson_val* errors = json::get(doc->root(), "errors");
  if (yyjson_is_arr(errors) && yyjson_arr_size(errors) > 0) {
    log::warn("mex notification has GQL errors: " + opName);
    return;
  }
  yyjson_val* data = json::get(doc->root(), "data");
  if (json::isNullish(data)) {
    log::warn("mex notification has null data: " + opName);
    return;
  }

  if (opName == "NotificationUserReachoutTimelockUpdate") {
    yyjson_val* payload = json::get(data, "xwa2_notify_account_reachout_timelock");
    if (json::isNullish(payload)) return;
    ConnectionUpdate::ReachoutTimelock t;
    yyjson_val* active = json::get(payload, "is_active");
    t.isActive = yyjson_is_bool(active) && yyjson_get_bool(active);
    t.enforcementType = "DEFAULT";
    if (t.isActive) {
      yyjson_val* ends = json::get(payload, "time_enforcement_ends");
      t.timeEnforcementEndsMs =
          yyjson_is_str(ends) ? toInt(orThrow(json::getString(ends))) * 1000 : utils::unixTimestampMs() + 60'000;
      yyjson_val* et = json::get(payload, "enforcement_type");
      if (yyjson_is_str(et)) t.enforcementType = orThrow(json::getString(et));
    }
    ConnectionUpdate u;
    u.reachoutTimeLock = t;
    ev.emit(u);
  } else if (opName == "MessageCappingInfoNotification") {
    yyjson_val* payload = json::get(data, "xwa2_notify_new_chat_messages_capping_info_update");
    if (!json::isNullish(payload)) ev.emit(MessageCappingUpdate{json::toText(payload)});
  } else if (opName.rfind("Notification", 0) == 0 || opName == "NewsletterResponseStateUpdate") {
    handleLegacyMexNewsletterNotification(n);
  } else {
    log::debug("unhandled mex notification " + opName);
  }
}

void MessagesRecvSocket::handleLegacyMexNewsletterNotification(const BinaryNode& n) {
  const BinaryNode* mexNode = getChild(n, "mex");
  const BinaryNode* payloadNode = nullptr;
  if (mexNode && !contentText(*mexNode).empty()) {
    payloadNode = mexNode;
  } else {
    payloadNode = getChild(n, "update");
    if (!payloadNode && !binary::getAllChildren(n).empty()) payloadNode = &binary::getAllChildren(n)[0];
  }
  if (!payloadNode || contentText(*payloadNode).empty()) {
    log::warn("invalid mex newsletter notification");
    return;
  }
  auto doc = json::Doc::parse(contentText(*payloadNode));
  if (!doc) {
    log::error("failed to parse mex newsletter notification");
    return;
  }
  yyjson_val* root = doc->root();
  std::string operation;
  if (auto* op = json::get(root, "operation"); yyjson_is_str(op)) operation = orThrow(json::getString(op));
  else operation = attrOr(*payloadNode, "op_name");
  yyjson_val* updates = json::get(root, "updates");
  std::vector<yyjson_val*> list;
  if (yyjson_is_arr(updates)) {
    json::forEachElement(updates, [&](yyjson_val* u) { list.push_back(u); });
  } else if (auto* lp = json::get(json::get(root, "data"), "xwa2_notify_linked_profiles"); !json::isNullish(lp)) {
    list.push_back(lp);
  }
  if (list.empty() || operation.empty()) {
    log::warn("invalid mex newsletter notification content");
    return;
  }
  auto str = [](yyjson_val* v, const char* k) {
    yyjson_val* x = json::get(v, k);
    return yyjson_is_str(x) ? orThrow(json::getString(x)) : std::string();
  };

  if (operation == "NotificationNewsletterUpdate") {
    for (yyjson_val* u : list) {
      yyjson_val* settings = json::get(u, "settings");
      if (!str(u, "jid").empty() && yyjson_is_obj(settings) && yyjson_obj_size(settings) > 0)
        ev.emit(NewsletterSettingsUpdate{str(u, "jid"), json::toText(settings)});
    }
  } else if (operation == "NotificationNewsletterAdminPromote") {
    for (yyjson_val* u : list)
      if (!str(u, "jid").empty() && !str(u, "user").empty())
        ev.emit(NewsletterParticipantsUpdate{str(u, "jid"), attrOr(n, "from"), str(u, "user"), "ADMIN", "promote"});
  } else if (operation == "NotificationLinkedProfilesUpdates") {
    for (yyjson_val* u : list) {
      const std::string lid = str(u, "jid");
      std::vector<signal::LIDMapping> mappings;
      json::forEachElement(json::get(u, "added_profiles"), [&](yyjson_val* p) {
        std::string pn = yyjson_is_str(p) ? orThrow(json::getString(p)) : str(p, "pn");
        if (pn.empty() && !yyjson_is_str(p)) pn = str(p, "jid");
        if (!lid.empty() && !pn.empty()) {
          ev.emit(LidMappingUpdate{lid, pn});
          mappings.push_back({pn, lid});
        }
      });
      orThrow(signalRepository().lidMapping().storeLIDPNMappings(mappings));
    }
  } else {
    log::info("unhandled mex newsletter notification " + operation);
  }
}

void MessagesRecvSocket::trackTcTokenJid(const std::string& jid) {
  if (jid.empty() || jid == utils::kTcTokenIndexKey) return;
  std::lock_guard<std::mutex> lk(miscMtx_);
  if (!tcTokenKnownJids_.insert(jid).second) return;
  if (tcTokenIndexTimer_) cancelScheduled(*tcTokenIndexTimer_);
  tcTokenIndexTimer_ = schedule(5s, [this]() {
    {
      std::lock_guard<std::mutex> lk2(miscMtx_);
      tcTokenIndexTimer_.reset();
    }
    try {
      flushTcTokenIndex();
    } catch (const std::exception& e) {
      log::warn(std::string("failed to save tctoken index: ") + e.what());
    }
  });
}

void MessagesRecvSocket::flushTcTokenIndex() {
  std::vector<std::string> jids;
  {
    std::lock_guard<std::mutex> lk(miscMtx_);
    jids.assign(tcTokenKnownJids_.begin(), tcTokenKnownJids_.end());
  }
  orThrow(keys().setOne(auth::KeyType::TcToken, utils::kTcTokenIndexKey, utils::buildMergedTcTokenIndexWrite(keys(), jids)));
}

void MessagesRecvSocket::handlePrivacyTokenNotification(const BinaryNode& n) {
  if (!getChild(n, "tokens")) return;
  const std::string from = jidNormalizedUser(attrOr(n, "from"));
  const std::string senderLidAttr = attrOr(n, "sender_lid");
  std::string fallbackJid;
  if (!senderLidAttr.empty() && isLidUser(jidNormalizedUser(senderLidAttr)))
    fallbackJid = jidNormalizedUser(senderLidAttr);
  else fallbackJid = utils::resolveTcTokenJid(from, signalRepository().lidMapping());
  utils::storeTcTokensFromIqResult(n, fallbackJid, keys(), signalRepository().lidMapping(),
                                   [this](const std::string& jid) { trackTcTokenJid(jid); });
}

// ============================================================== <call>, <ack>

void MessagesRecvSocket::setCallInterceptor(std::function<bool(const BinaryNode&)> interceptor) {
  std::lock_guard<std::mutex> lk(callInterceptorMtx_);
  callInterceptor_ = std::move(interceptor);
}

void MessagesRecvSocket::handleCall(const BinaryNode& n) {
  std::function<bool(const BinaryNode&)> intercept;
  {
    std::lock_guard<std::mutex> lk(callInterceptorMtx_);
    intercept = callInterceptor_;  // a copy: the interceptor may replace itself
  }
  bool acked = false;
  if (intercept) {
    try {
      acked = intercept(n);
    } catch (const std::exception& e) {
      log::error(std::string("call interceptor: ") + e.what());
    }
  }
  try {
    const auto& kids = binary::getAllChildren(n);
    if (kids.empty()) throw WaError("Missing call info in call node");
    const BinaryNode& info = kids[0];
    WACallEvent call;
    call.status = utils::getCallStatusFromNode(info);
    call.id = attrOr(info, "call-id");
    call.from = attrOr(info, "from");
    if (call.from.empty()) call.from = attrOr(info, "call-creator");
    call.chatId = attrOr(n, "from");
    call.callerPn = optAttr(info, "caller_pn");
    call.dateMs = toInt(attrOr(n, "t")) * 1000;
    call.offline = !attrOr(n, "offline").empty();

    if (call.status == "relaylatency") {
      std::string v = attrOr(info, "latency");
      if (v.empty()) v = attrOr(info, "latency_ms");
      if (v.empty()) v = attrOr(info, "latency-ms");
      double latency = 0;
      if (std::from_chars(v.data(), v.data() + v.size(), latency).ec == std::errc()) call.latencyMs = latency;
    }
    if (call.status == "offer") {
      call.isVideo = getChild(info, "video") != nullptr;
      call.isGroup = attrOr(info, "type") == "group" || !attrOr(info, "group-jid").empty();
      call.groupJid = optAttr(info, "group-jid");
      callOfferCache_->set(call.id, call);
    }
    if (auto existing = callOfferCache_->get(call.id)) {
      call.isVideo = existing->isVideo;
      call.isGroup = existing->isGroup;
      if (!call.callerPn) call.callerPn = existing->callerPn;
    }
    if (call.status == "reject" || call.status == "accept" || call.status == "timeout" || call.status == "terminate")
      callOfferCache_->del(call.id);
    ev.emit(CallUpdate{{call}});
  } catch (const std::exception& e) {
    log::error(std::string("error in handling call: ") + e.what());
  }
  if (acked) return;
  try {
    sendMessageAck(n);
  } catch (const std::exception& e) {
    log::error(std::string("failed to ack call: ") + e.what());
  }
}

void MessagesRecvSocket::handleBadAck(const BinaryNode& n) {
  const std::string error = attrOr(n, "error");
  if (error.empty()) return;
  WAMessageKey key;
  key.remoteJid = attrOr(n, "from");
  key.fromMe = true;
  key.id = attrOr(n, "id");

  const bool isReachoutTimelocked = error == std::to_string(utils::NackReason::SenderReachoutTimelocked);
  if (error == utils::ServerErrorCode::MessageAccountRestriction)
    log::warn("error 463: account restricted or missing tctoken for contact " + key.remoteJid);
  else if (error == utils::ServerErrorCode::SmaxInvalid)
    log::warn("smax-invalid (479): stanza rejected by server for " + key.id);
  else log::warn("received error in ack: " + error + " for " + key.id);

  WAMessageUpdate u;
  u.key = key;
  u.update.set_status(proto::WebMessageInfo_Status_ERROR);
  u.update.add_messagestubparameters(error);
  if (isReachoutTimelocked) u.update.add_messagestubparameters(utils::kAccountRestrictedText);
  ev.emit(MessagesUpdate{{u}});
}

}  // namespace wa::socket
