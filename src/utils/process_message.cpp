#include "utils/process_message.h"

#include "binary/jid.h"
#include "crypto/cipher.h"
#include "json.h"
#include "logger.h"
#include "utils/generics.h"
#include "utils/proto_json.h"
#include "wa_error.h"

namespace wa::utils {

using namespace binary;
using Stub = proto::WebMessageInfo_StubType;
using PType = proto::Message_ProtocolMessage_Type;

namespace {
std::string hostedToPlain(const std::string& jid) {
  const FullJid d = jidDecode(jid);
  return jidEncode(d.user, isHostedPnUser(jid) ? "s.whatsapp.net" : "lid");
}

std::string normalizeKeyJid(const std::string& jid) {
  if (isHostedPnUser(jid) || isHostedLidUser(jid)) return hostedToPlain(jid);
  return jidNormalizedUser(jid);
}

Bytes toBytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

// process-message.ts decryptPollVote / decryptEventResponse share this scheme.
std::string decryptAddOn(const std::string& msgId, const std::string& creatorJid, const std::string& actorJid,
                         const std::string& label, const Bytes& encKey, const std::string& encPayload,
                         const std::string& encIv) {
  Bytes sign = toBytes(msgId + creatorJid + actorJid + label);
  sign.push_back(1);
  const Bytes key0 = crypto::hmacSha256(Bytes(32, 0), encKey);  // hmacSign(encKey, zeros)
  const Bytes decKey = crypto::hmacSha256(key0, sign);          // hmacSign(sign, key0)
  std::string aadStr = msgId;
  aadStr.push_back('\0');
  aadStr += actorJid;
  const Bytes plain = orThrow(crypto::aesGcmDecrypt(toBytes(encPayload), decKey, toBytes(encIv), toBytes(aadStr)));
  return std::string(plain.begin(), plain.end());
}
}  // namespace

void cleanMessage(WAMessage& message, const std::string& meId, const std::string& meLid) {
  message.key.remoteJid = normalizeKeyJid(message.key.remoteJid);
  message.key.participant = normalizeKeyJid(message.key.participant);

  if (!message.hasMessage()) return;
  // normalizeMessageContent, but mutable
  proto::Message* content = message.mutableMessage();
  for (int i = 0; i < 5; i++) {
    proto::Message_FutureProofMessage* inner = nullptr;
    if (content->has_ephemeralmessage()) inner = content->mutable_ephemeralmessage();
    else if (content->has_viewoncemessage()) inner = content->mutable_viewoncemessage();
    else if (content->has_documentwithcaptionmessage()) inner = content->mutable_documentwithcaptionmessage();
    else if (content->has_viewoncemessagev2()) inner = content->mutable_viewoncemessagev2();
    else if (content->has_viewoncemessagev2extension()) inner = content->mutable_viewoncemessagev2extension();
    else if (content->has_editedmessage()) inner = content->mutable_editedmessage();
    else if (content->has_associatedchildmessage()) inner = content->mutable_associatedchildmessage();
    else if (content->has_groupstatusmessage()) inner = content->mutable_groupstatusmessage();
    else if (content->has_groupstatusmessagev2()) inner = content->mutable_groupstatusmessagev2();
    if (!inner) break;
    content = inner->mutable_message();
  }

  // Reactions / poll votes carry the target key from the sender's
  // perspective; map it to ours.
  auto normaliseKey = [&](proto::MessageKey* msgKey) {
    if (message.key.fromMe) return;
    const std::string who = !msgKey->participant().empty() ? msgKey->participant() : msgKey->remotejid();
    if (!msgKey->fromme()) {
      msgKey->set_fromme((!meId.empty() && areJidsSameUser(who, meId)) ||
                         (!meLid.empty() && areJidsSameUser(who, meLid)));
    } else {
      msgKey->set_fromme(false);
    }
    msgKey->set_remotejid(message.key.remoteJid);
    if (msgKey->participant().empty() && !message.key.participant.empty())
      msgKey->set_participant(message.key.participant);
  };
  if (content->has_reactionmessage()) normaliseKey(content->mutable_reactionmessage()->mutable_key());
  if (content->has_pollupdatemessage())
    normaliseKey(content->mutable_pollupdatemessage()->mutable_pollcreationmessagekey());
}

bool isRealMessage(const WAMessage& message) {
  const proto::Message* content = message.hasMessage() ? normalizeMessageContent(&message.message()) : nullptr;
  const bool hasSomeContent = !getContentType(content).empty();
  const int stub = message.info.messagestubtype();
  const bool realStub = stub == Stub::WebMessageInfo_StubType_CALL_MISSED_GROUP_VIDEO ||
                        stub == Stub::WebMessageInfo_StubType_CALL_MISSED_GROUP_VOICE ||
                        stub == Stub::WebMessageInfo_StubType_CALL_MISSED_VIDEO ||
                        stub == Stub::WebMessageInfo_StubType_CALL_MISSED_VOICE ||
                        stub == Stub::WebMessageInfo_StubType_GROUP_PARTICIPANT_ADD;
  return (content || realStub) && hasSomeContent && !(content && content->has_protocolmessage()) &&
         !(content && content->has_reactionmessage()) && !(content && content->has_pollupdatemessage());
}

bool shouldIncrementChatUnread(const WAMessage& message) { return !message.key.fromMe && !message.hasStub(); }

std::string getChatId(const WAMessageKey& key) {
  if (key.remoteJid.empty()) throw WaError("Cannot derive chat id: message key is missing remoteJid");
  if (isJidBroadcast(key.remoteJid) && !isJidStatusBroadcast(key.remoteJid) && !key.fromMe) {
    if (key.participant.empty()) throw WaError("Cannot derive chat id: broadcast message key is missing participant");
    return key.participant;
  }
  return key.remoteJid;
}

proto::Message_PollVoteMessage decryptPollVote(const proto::Message_PollEncValue& vote, const PollContext& c) {
  proto::Message_PollVoteMessage out;
  const std::string plain = decryptAddOn(c.pollMsgId, c.pollCreatorJid, c.voterJid, "Poll Vote", c.pollEncKey,
                                         vote.encpayload(), vote.enciv());
  if (!out.ParseFromString(plain)) throw WaError("invalid poll vote payload");
  return out;
}

proto::Message_EventResponseMessage decryptEventResponse(const proto::Message_EncEventResponseMessage& r,
                                                         const EventContext& c) {
  proto::Message_EventResponseMessage out;
  const std::string plain = decryptAddOn(c.eventMsgId, c.eventCreatorJid, c.responderJid, "Event Response",
                                         c.eventEncKey, r.encpayload(), r.enciv());
  if (!out.ParseFromString(plain)) throw WaError("invalid event response payload");
  return out;
}

void processMessage(const WAMessage& message, ProcessMessageContext& ctx) {
  EventEmitter& ev = *ctx.ev;
  const auth::AuthCreds& creds = *ctx.creds;
  const std::string meId = creds.me ? creds.me->id : "";

  Chat chat;
  chat.set_id(jidNormalizedUser(getChatId(message.key)));
  bool chatChanged = false;
  const bool isRealMsg = isRealMessage(message);
  if (isRealMsg) {
    auto* hm = chat.add_messages();
    *hm->mutable_message() = message.toProto();
    chat.set_conversationtimestamp(message.info.messagetimestamp());
    if (shouldIncrementChatUnread(message)) chat.set_unreadcount(chat.unreadcount() + 1);
    chatChanged = true;
  }

  const proto::Message* content = message.hasMessage() ? normalizeMessageContent(&message.message()) : nullptr;

  if ((isRealMsg || (content && content->has_reactionmessage() && content->reactionmessage().key().fromme())) &&
      creds.accountSettings.unarchiveChats) {
    chat.set_archived(false);
    chat.set_readonly(false);
    chatChanged = true;
  }

  if (content && content->has_protocolmessage()) {
    const proto::Message_ProtocolMessage& protocolMsg = content->protocolmessage();
    const auto type = protocolMsg.type();
    const bool selfOnly = type == PType::Message_ProtocolMessage_Type_HISTORY_SYNC_NOTIFICATION ||
                          type == PType::Message_ProtocolMessage_Type_APP_STATE_SYNC_KEY_SHARE ||
                          type == PType::Message_ProtocolMessage_Type_LID_MIGRATION_MAPPING_SYNC ||
                          type == PType::Message_ProtocolMessage_Type_PEER_DATA_OPERATION_REQUEST_RESPONSE_MESSAGE;
    if (protocolMsg.has_type() && selfOnly && !message.key.fromMe) {
      log::warn("dropping spoofed self-only protocolMessage from non-self origin: " + message.key.id);
      return;
    }

    switch (type) {
      case PType::Message_ProtocolMessage_Type_HISTORY_SYNC_NOTIFICATION: {
        const auto& hist = protocolMsg.historysyncnotification();
        log::info("got history notification " + message.key.id +
                  " (process=" + (ctx.shouldProcessHistoryMsg ? "true" : "false") + ")");
        if (ctx.shouldProcessHistoryMsg) {
          if (hist.synctype() != proto::Message_HistorySyncType_ON_DEMAND && ctx.updateCreds) {
            const std::string entry = "{\"key\":" + messageKeyToJson(message.key) +
                                      ",\"messageTimestamp\":" + std::to_string(message.info.messagetimestamp()) + "}";
            ctx.updateCreds([&](auth::AuthCreds& c) {
              std::string& arr = c.processedHistoryMessagesJson;
              if (arr.empty() || arr == "[]") arr = "[" + entry + "]";
              else arr = arr.substr(0, arr.rfind(']')) + "," + entry + "]";
            });
          }
          const std::string& processed = creds.processedHistoryMessagesJson;
          const bool isLatest = processed.empty() || processed == "[]";
          if (ctx.processHistorySync) ctx.processHistorySync(hist, message, isLatest);
        }
        break;
      }
      case PType::Message_ProtocolMessage_Type_APP_STATE_SYNC_KEY_SHARE: {
        const auto& keys = protocolMsg.appstatesynckeyshare().keys();
        if (keys.empty()) {
          log::info("recv app state sync with 0 keys");
          break;
        }
        std::string newAppStateSyncKeyId;
        orThrow(ctx.keyStore->transaction(
            [&]() {
              for (const auto& k : keys) {
                const std::string& raw = k.keyid().keyid();
                const std::string strKeyId = base64Encode(Bytes(raw.begin(), raw.end()));
                orThrow(ctx.keyStore->setOne(auth::KeyType::AppStateSyncKey, strKeyId, protoToJson(k.keydata())));
                newAppStateSyncKeyId = strKeyId;
              }
            },
            meId));
        log::info("injecting new app state sync keys, latest " + newAppStateSyncKeyId);
        if (ctx.updateCreds) ctx.updateCreds([&](auth::AuthCreds& c) { c.myAppStateKeyId = newAppStateSyncKeyId; });
        break;
      }
      case PType::Message_ProtocolMessage_Type_REVOKE: {
        WAMessageUpdate u;
        u.key = message.key;
        u.key.id = protocolMsg.key().id();
        u.messageDeleted = true;
        u.update.set_messagestubtype(Stub::WebMessageInfo_StubType_REVOKE);
        *u.update.mutable_key() = message.key.toProto();
        ev.emit(MessagesUpdate{{u}});
        break;
      }
      case PType::Message_ProtocolMessage_Type_EPHEMERAL_SETTING:
        chat.set_ephemeralsettingtimestamp(static_cast<int64_t>(message.info.messagetimestamp()));
        chat.set_ephemeralexpiration(protocolMsg.ephemeralexpiration());  // 0 = off (Baileys: null)
        chatChanged = true;
        break;
      case PType::Message_ProtocolMessage_Type_PEER_DATA_OPERATION_REQUEST_RESPONSE_MESSAGE: {
        const auto& response = protocolMsg.peerdataoperationrequestresponsemessage();
        for (const auto& result : response.peerdataoperationresult()) {
          if (!result.has_placeholdermessageresendresponse() ||
              !result.placeholdermessageresendresponse().has_webmessageinfobytes())
            continue;
          proto::WebMessageInfo info;
          if (!info.ParseFromString(result.placeholdermessageresendresponse().webmessageinfobytes())) {
            log::warn("failed to decode placeholder resend response " + response.stanzaid());
            continue;
          }
          const std::string msgId = info.key().id();
          std::optional<std::optional<WAMessage>> cached;
          if (!msgId.empty() && ctx.placeholderResendCache) {
            cached = ctx.placeholderResendCache->get(msgId);
            ctx.placeholderResendCache->del(msgId);
          }
          WAMessage finalMsg;
          if (cached && *cached) {
            finalMsg = **cached;  // keep the original key (LID details etc.)
            *finalMsg.mutableMessage() = info.message();
            if (info.messagetimestamp()) finalMsg.info.set_messagetimestamp(info.messagetimestamp());
          } else {
            finalMsg = WAMessage::fromProto(info);
          }
          log::debug("received placeholder resend for " + msgId);
          ev.emit(MessagesUpsert{{finalMsg}, "notify", response.stanzaid()});
        }
        break;
      }
      case PType::Message_ProtocolMessage_Type_MESSAGE_EDIT: {
        WAMessageUpdate u;
        u.key = message.key;
        u.key.id = protocolMsg.key().id();
        *u.update.mutable_message()->mutable_editedmessage()->mutable_message() = protocolMsg.editedmessage();
        u.update.set_messagetimestamp(protocolMsg.timestampms()
                                          ? static_cast<uint64_t>(protocolMsg.timestampms() / 1000)
                                          : message.info.messagetimestamp());
        ev.emit(MessagesUpdate{{u}});
        break;
      }
      case PType::Message_ProtocolMessage_Type_GROUP_MEMBER_LABEL_CHANGE:
        if (!protocolMsg.memberlabel().label().empty())
          ev.emit(GroupMemberTagUpdate{chat.id(), message.key.participant, message.key.participantAlt,
                                       protocolMsg.memberlabel().label(),
                                       static_cast<int64_t>(message.info.messagetimestamp())});
        break;
      case PType::Message_ProtocolMessage_Type_LID_MIGRATION_MAPPING_SYNC: {
        proto::LIDMigrationMappingSyncPayload payload;
        if (!payload.ParseFromString(protocolMsg.lidmigrationmappingsyncmessage().encodedmappingpayload())) {
          log::warn("invalid LID migration mapping payload");
          break;
        }
        std::vector<signal::LIDMapping> pairs;
        for (const auto& m : payload.pntolidmappings()) {
          const uint64_t lid = m.latestlid() ? m.latestlid() : m.assignedlid();
          pairs.push_back({std::to_string(m.pn()) + "@s.whatsapp.net", std::to_string(lid) + "@lid"});
        }
        orThrow(ctx.signalRepository->lidMapping().storeLIDPNMappings(pairs));
        for (const auto& p : pairs) orThrow(ctx.signalRepository->migrateSession(p.pn, p.lid));
        break;
      }
      default: break;
    }
  } else if (content && content->has_reactionmessage()) {
    MessageReaction r;
    const auto& rm = content->reactionmessage();
    if (rm.has_text()) r.reaction.set_text(rm.text());
    if (rm.has_groupingkey()) r.reaction.set_groupingkey(rm.groupingkey());
    if (rm.has_sendertimestampms()) r.reaction.set_sendertimestampms(rm.sendertimestampms());
    *r.reaction.mutable_key() = message.key.toProto();
    r.key = WAMessageKey::fromProto(rm.key());
    ev.emit(MessagesReaction{{r}});
  } else if (content && content->has_enceventresponsemessage()) {
    const auto& enc = content->enceventresponsemessage();
    const WAMessageKey creationKey = WAMessageKey::fromProto(enc.eventcreationmessagekey());
    std::optional<proto::Message> eventMsg = ctx.getMessage ? ctx.getMessage(creationKey) : std::nullopt;
    if (!eventMsg) {
      log::warn("event creation message not found, cannot decrypt response");
    } else {
      try {
        const std::string meNorm = jidNormalizedUser(meId);
        std::string creatorKey = !creationKey.participant.empty() ? creationKey.participant : creationKey.remoteJid;
        std::string creatorPn = creatorKey;
        if (isLidUser(creatorKey)) creatorPn = orThrow(ctx.signalRepository->lidMapping().getPNForLID(creatorKey)).value_or("");
        WAMessageKey ck;
        ck.remoteJid = jidNormalizedUser(creatorPn);
        ck.fromMe = meNorm == creatorPn;
        const std::string eventCreatorJid = getKeyAuthor(ck, meNorm);
        const std::string responderJid = getKeyAuthor(message.key, meNorm);
        const std::string& secret = eventMsg->messagecontextinfo().messagesecret();
        if (secret.empty()) {
          log::warn("event response: missing messageSecret for decryption");
        } else {
          proto::Message_EventResponseMessage resp = decryptEventResponse(
              enc, {eventCreatorJid, creationKey.id, Bytes(secret.begin(), secret.end()), responderJid});
          WAMessageUpdate u;
          u.key = creationKey;
          auto* er = u.update.add_eventresponses();
          *er->mutable_eventresponsemessagekey() = message.key.toProto();
          er->set_timestampms(resp.timestampms());
          *er->mutable_eventresponsemessage() = resp;
          ev.emit(MessagesUpdate{{u}});
        }
      } catch (const std::exception& e) {
        log::warn(std::string("failed to decrypt event response: ") + e.what());
      }
    }
  } else if (message.hasStub()) {
    const std::string jid = message.key.remoteJid;
    const auto& params = message.info.messagestubparameters();
    std::vector<GroupParticipant> participants;
    auto parseParticipants = [&]() {
      participants.clear();
      for (const auto& p : params) {
        try {
          participants.push_back(GroupParticipant::fromJson(p));
        } catch (const std::exception& e) {  // Baileys skips entries it cannot parse
          log::debug(std::string("stub participant skipped: ") + e.what());
        }
      }
    };
    auto emitParticipantsUpdate = [&](const char* action) {
      ev.emit(GroupParticipantsUpdate{jid, message.key.participant, message.key.participantAlt,
                                      message.key.participantUsername, participants, action});
    };
    auto groupUpdate = [&]() {
      GroupMetadata g;
      g.id = jid;
      if (!message.key.participant.empty()) g.author = message.key.participant;
      if (!message.key.participantAlt.empty()) g.authorPn = message.key.participantAlt;
      if (!message.key.participantUsername.empty()) g.authorUsername = message.key.participantUsername;
      return g;
    };
    auto participantsIncludesMe = [&]() {
      for (const auto& p : participants)
        if (p.phoneNumber && areJidsSameUser(meId, *p.phoneNumber)) return true;
      return false;
    };
    const std::string p0 = params.empty() ? "" : params[0];
    auto on = [](const std::string& v) { return v == "true" || v == "on"; };

    switch (message.info.messagestubtype()) {
      case Stub::WebMessageInfo_StubType_GROUP_PARTICIPANT_CHANGE_NUMBER:
        parseParticipants();
        emitParticipantsUpdate("modify");
        break;
      case Stub::WebMessageInfo_StubType_GROUP_PARTICIPANT_LEAVE:
      case Stub::WebMessageInfo_StubType_GROUP_PARTICIPANT_REMOVE:
        parseParticipants();
        emitParticipantsUpdate("remove");
        if (participantsIncludesMe()) {
          chat.set_readonly(true);
          chatChanged = true;
        }
        break;
      case Stub::WebMessageInfo_StubType_GROUP_PARTICIPANT_ADD:
      case Stub::WebMessageInfo_StubType_GROUP_PARTICIPANT_INVITE:
      case Stub::WebMessageInfo_StubType_GROUP_PARTICIPANT_ADD_REQUEST_JOIN:
        parseParticipants();
        if (participantsIncludesMe()) {
          chat.set_readonly(false);
          chatChanged = true;
        }
        emitParticipantsUpdate("add");
        break;
      case Stub::WebMessageInfo_StubType_GROUP_PARTICIPANT_DEMOTE:
        parseParticipants();
        emitParticipantsUpdate("demote");
        break;
      case Stub::WebMessageInfo_StubType_GROUP_PARTICIPANT_PROMOTE:
        parseParticipants();
        emitParticipantsUpdate("promote");
        break;
      case Stub::WebMessageInfo_StubType_GROUP_CHANGE_ANNOUNCE: {
        GroupMetadata g = groupUpdate();
        g.announce = on(p0);
        ev.emit(GroupsUpdate{{g}});
        break;
      }
      case Stub::WebMessageInfo_StubType_GROUP_CHANGE_RESTRICT: {
        GroupMetadata g = groupUpdate();
        g.restrict = on(p0);
        ev.emit(GroupsUpdate{{g}});
        break;
      }
      case Stub::WebMessageInfo_StubType_GROUP_CHANGE_SUBJECT: {
        chat.set_name(p0);
        chatChanged = true;
        GroupMetadata g = groupUpdate();
        g.subject = p0;
        ev.emit(GroupsUpdate{{g}});
        break;
      }
      case Stub::WebMessageInfo_StubType_GROUP_CHANGE_DESCRIPTION: {
        chat.set_description(p0);
        chatChanged = true;
        GroupMetadata g = groupUpdate();
        g.desc = p0;
        ev.emit(GroupsUpdate{{g}});
        break;
      }
      case Stub::WebMessageInfo_StubType_GROUP_CHANGE_INVITE_LINK: {
        GroupMetadata g = groupUpdate();
        g.inviteCode = p0;
        ev.emit(GroupsUpdate{{g}});
        break;
      }
      case Stub::WebMessageInfo_StubType_GROUP_MEMBER_ADD_MODE: {
        GroupMetadata g = groupUpdate();
        g.memberAddMode = p0 == "all_member_add";
        ev.emit(GroupsUpdate{{g}});
        break;
      }
      case Stub::WebMessageInfo_StubType_GROUP_MEMBERSHIP_JOIN_APPROVAL_MODE: {
        GroupMetadata g = groupUpdate();
        g.joinApprovalMode = p0 == "on";
        ev.emit(GroupsUpdate{{g}});
        break;
      }
      case Stub::WebMessageInfo_StubType_GROUP_MEMBERSHIP_JOIN_APPROVAL_REQUEST_NON_ADMIN_ADD: {
        GroupJoinRequest r{jid,
                           message.key.participant,
                           message.key.participantAlt,
                           message.key.participantUsername,
                           "",
                           "",
                           params.size() > 1 ? params[1] : "",
                           params.size() > 2 ? params[2] : ""};
        try {
          json::Doc d = orThrow(json::Doc::parse(p0));
          if (auto* v = json::get(d.root(), "lid"); v && yyjson_is_str(v)) r.participant = orThrow(json::getString(v));
          if (auto* v = json::get(d.root(), "pn"); v && yyjson_is_str(v)) r.participantPn = orThrow(json::getString(v));
        } catch (const std::exception&) {  // a plain JID, not JSON: keep the parameter as is
        }
        ev.emit(r);
        break;
      }
      default: break;
    }
  }

  if (chatChanged) {
    ChatsUpdate update;
    update.updates.push_back(std::move(chat));
    ev.emit(std::move(update));
  }
}

}  // namespace wa::utils
