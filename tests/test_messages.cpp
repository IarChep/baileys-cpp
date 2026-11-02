// M2c: the message pipeline against vectors produced by Baileys itself
// (tests/interop/gen_messages.mjs -> messages_vectors.json).
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <fstream>
#include <set>
#include <sstream>
#include <thread>

#include "auth/keys.h"
#include "binary/node_utils.h"
#include "crypto/cipher.h"
#include "json.h"
#include "utils/decode_wa_message.h"
#include "utils/generics.h"
#include "utils/group_metadata.h"
#include "utils/message_retry_manager.h"
#include "utils/messages.h"
#include "utils/process_message.h"
#include "utils/proto_json.h"
#include "utils/tc_token.h"
#include "wa_error.h"

using namespace wa;
using binary::BinaryNode;

namespace {

std::string readVectors() {
  std::ifstream f(std::string(WA_INTEROP_DIR) + "/messages_vectors.json");
  std::stringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

const json::Doc& vectors() {
  static json::Doc doc = json::Doc::parse(readVectors()).value();
  return doc;
}

yyjson_val* V(const char* key) { return json::get(vectors().root(), key); }

std::string str(yyjson_val* obj, const char* key) {
  yyjson_val* v = json::get(obj, key);
  return yyjson_is_str(v) ? json::getString(v).value() : std::string();
}

BinaryNode nodeFromJson(yyjson_val* v) {
  BinaryNode n;
  n.tag = str(v, "tag");
  json::forEachMember(json::get(v, "attrs"), [&](std::string_view k, yyjson_val* a) {
    if (yyjson_is_str(a)) n.attrs[std::string(k)] = json::getString(a).value();
  });
  yyjson_val* content = json::get(v, "content");
  if (yyjson_is_arr(content)) {
    std::vector<BinaryNode> kids;
    json::forEachElement(content, [&](yyjson_val* c) { kids.push_back(nodeFromJson(c)); });
    n.content = std::move(kids);
  } else if (yyjson_is_obj(content)) {
    n.content = json::getBuffer(content).value();
  }
  return n;
}

Bytes b64(const std::string& s) { return base64Decode(s); }

}  // namespace

TEST(Messages, DecodeMessageNodeMatchesBaileys) {
  const std::string meId = "15550001111:7@s.whatsapp.net", meLid = "99990001111:7@lid";
  int n = 0;
  json::forEachElement(V("decode"), [&](yyjson_val* c) {
    const BinaryNode stanza = nodeFromJson(json::get(c, "stanza"));
    SCOPED_TRACE(binary::toString(stanza));
    if (yyjson_val* err = json::get(c, "error")) {
      try {
        (void)utils::decodeMessageNode(stanza, meId, meLid);
        ADD_FAILURE() << "expected error: " << json::getString(err).value();
      } catch (const WaError& e) {
        EXPECT_EQ(e.what(), json::getString(err).value());
      }
      return;
    }
    const utils::DecodedMessage d = utils::decodeMessageNode(stanza, meId, meLid);
    yyjson_val* r = json::get(c, "result");
    yyjson_val* fm = json::get(r, "fullMessage");
    yyjson_val* key = json::get(fm, "key");
    EXPECT_EQ(d.author, str(r, "author"));
    EXPECT_EQ(d.sender, str(r, "sender"));
    EXPECT_EQ(d.fullMessage.key.remoteJid, str(key, "remoteJid"));
    EXPECT_EQ(d.fullMessage.key.fromMe, json::getBool(json::get(key, "fromMe")).value());
    EXPECT_EQ(d.fullMessage.key.id, str(key, "id"));
    EXPECT_EQ(d.fullMessage.key.participant, str(key, "participant"));
    EXPECT_EQ(d.fullMessage.key.remoteJidAlt, str(key, "remoteJidAlt"));
    EXPECT_EQ(d.fullMessage.key.participantAlt, str(key, "participantAlt"));
    EXPECT_EQ(d.fullMessage.key.remoteJidUsername, str(key, "remoteJidUsername"));
    EXPECT_EQ(d.fullMessage.key.addressingMode, str(key, "addressingMode"));
    EXPECT_EQ(d.fullMessage.key.serverId, str(key, "server_id"));
    EXPECT_EQ(static_cast<int64_t>(d.fullMessage.info.messagetimestamp()),
              json::getInt(json::get(fm, "messageTimestamp")).value());
    EXPECT_EQ(d.fullMessage.info.pushname(), str(fm, "pushName"));
    EXPECT_EQ(d.fullMessage.category, str(fm, "category"));
    EXPECT_EQ(d.fullMessage.info.broadcast(), json::getBool(json::get(fm, "broadcast")).value());
    if (yyjson_val* st = json::get(fm, "status")) {
      EXPECT_EQ(d.fullMessage.info.status(), json::getInt(st).value());
    } else EXPECT_FALSE(d.fullMessage.info.has_status());
    n++;
  });
  EXPECT_GE(n, 9);
}

TEST(Messages, AckStanzaMatchesBaileys) {
  json::forEachElement(V("ack"), [&](yyjson_val* c) {
    const BinaryNode in = nodeFromJson(json::get(c, "node"));
    const BinaryNode expected = nodeFromJson(json::get(c, "result"));
    const BinaryNode got =
        utils::buildAckStanza(in, static_cast<int>(json::getInt(json::get(c, "code")).value()), "15550001111:7@s.whatsapp.net");
    EXPECT_EQ(got.tag, expected.tag);
    EXPECT_EQ(got.attrs, expected.attrs) << binary::toString(got) << " vs " << binary::toString(expected);
  });
}

TEST(Messages, PollVoteAndEventResponseDecryption) {
  json::forEachElement(V("poll"), [&](yyjson_val* c) {
    proto::Message_PollEncValue enc;
    const Bytes payload = b64(str(c, "encPayload")), iv = b64(str(c, "encIv"));
    enc.set_encpayload(payload.data(), payload.size());
    enc.set_enciv(iv.data(), iv.size());
    const auto vote = utils::decryptPollVote(
        enc, {str(c, "pollCreatorJid"), str(c, "pollMsgId"), b64(str(c, "pollEncKey")), str(c, "voterJid")});
    std::vector<std::string> expected;
    json::forEachElement(json::get(c, "selectedOptions"),
                         [&](yyjson_val* o) { expected.push_back(json::getString(o).value()); });
    ASSERT_EQ(vote.selectedoptions_size(), static_cast<int>(expected.size()));
    for (int i = 0; i < vote.selectedoptions_size(); i++) {
      const std::string& s = vote.selectedoptions(i);
      EXPECT_EQ(base64Encode(Bytes(s.begin(), s.end())), expected[i]);
    }
    // wrong voter -> GCM auth failure
    EXPECT_ANY_THROW(utils::decryptPollVote(
        enc, {str(c, "pollCreatorJid"), str(c, "pollMsgId"), b64(str(c, "pollEncKey")), "1@s.whatsapp.net"}));
  });
  json::forEachElement(V("event"), [&](yyjson_val* c) {
    proto::Message_EncEventResponseMessage enc;
    const Bytes payload = b64(str(c, "encPayload")), iv = b64(str(c, "encIv"));
    enc.set_encpayload(payload.data(), payload.size());
    enc.set_enciv(iv.data(), iv.size());
    const auto resp = utils::decryptEventResponse(
        enc, {str(c, "eventCreatorJid"), str(c, "eventMsgId"), b64(str(c, "eventEncKey")), str(c, "responderJid")});
    EXPECT_EQ(resp.response(), json::getInt(json::get(c, "response")).value());
    EXPECT_EQ(resp.timestampms(), json::getInt(json::get(c, "timestampMs")).value());
  });
}

TEST(Messages, ExtractGroupMetadataMatchesBaileys) {
  yyjson_val* g = V("group");
  const GroupMetadata m = utils::extractGroupMetadata(nodeFromJson(json::get(g, "node")));
  yyjson_val* e = json::get(g, "metadata");
  EXPECT_EQ(m.id, str(e, "id"));
  EXPECT_EQ(m.subject.value_or(""), str(e, "subject"));
  EXPECT_EQ(m.addressingMode.value_or(""), str(e, "addressingMode"));
  EXPECT_EQ(m.owner.value_or(""), str(e, "owner"));
  EXPECT_EQ(m.ownerCountryCode.value_or(""), str(e, "owner_country_code"));
  EXPECT_EQ(m.desc.value_or(""), str(e, "desc"));
  EXPECT_EQ(m.descOwner.value_or(""), str(e, "descOwner"));
  EXPECT_EQ(m.descId.value_or(""), str(e, "descId"));
  EXPECT_EQ(*m.descTime, json::getInt(json::get(e, "descTime")).value());
  EXPECT_EQ(*m.creation, json::getInt(json::get(e, "creation")).value());
  EXPECT_EQ(*m.subjectTime, json::getInt(json::get(e, "subjectTime")).value());
  EXPECT_EQ(*m.size, json::getInt(json::get(e, "size")).value());
  EXPECT_EQ(*m.announce, json::getBool(json::get(e, "announce")).value());
  EXPECT_EQ(*m.restrict, json::getBool(json::get(e, "restrict")).value());
  EXPECT_EQ(*m.joinApprovalMode, json::getBool(json::get(e, "joinApprovalMode")).value());
  EXPECT_EQ(*m.memberAddMode, json::getBool(json::get(e, "memberAddMode")).value());
  EXPECT_EQ(*m.isCommunity, json::getBool(json::get(e, "isCommunity")).value());
  EXPECT_EQ(*m.ephemeralDuration, json::getInt(json::get(e, "ephemeralDuration")).value());
  std::vector<std::string> expected;
  json::forEachElement(json::get(g, "participantsJson"),
                       [&](yyjson_val* p) { expected.push_back(json::getString(p).value()); });
  ASSERT_EQ(m.participants.size(), expected.size());
  for (size_t i = 0; i < expected.size(); i++) {
    EXPECT_EQ(m.participants[i].toJson(), expected[i]);  // JSON.stringify byte-exact
    EXPECT_EQ(GroupParticipant::fromJson(expected[i]).toJson(), expected[i]);
  }
}

namespace {
WAMessage messageFromJson(yyjson_val* in) {
  WAMessage m;
  yyjson_val* key = json::get(in, "key");
  m.key.remoteJid = str(key, "remoteJid");
  m.key.fromMe = json::getBool(json::get(key, "fromMe")).value();
  m.key.id = str(key, "id");
  m.key.participant = str(key, "participant");
  m.key.participantAlt = str(key, "participantAlt");
  if (yyjson_val* t = json::get(in, "messageTimestamp")) m.info.set_messagetimestamp(json::getInt(t).value());
  if (yyjson_val* msg = json::get(in, "message")) {
    EXPECT_TRUE(utils::protoFromJson(json::toText(msg), m.mutableMessage()));
  }
  if (yyjson_val* st = json::get(in, "messageStubType"))
    m.info.set_messagestubtype(static_cast<proto::WebMessageInfo_StubType>(json::getInt(st).value()));
  json::forEachElement(json::get(in, "messageStubParameters"),
                       [&](yyjson_val* p) { m.info.add_messagestubparameters(json::getString(p).value()); });
  return m;
}
}  // namespace

TEST(Messages, ProcessMessageEventsMatchBaileys) {
  auto mem = std::make_shared<auth::MemoryKeyStore>();
  auth::TransactionalKeyStore keys(mem);
  auth::AuthCreds creds = auth::initAuthCreds();
  creds.me = auth::Me{"15550001111:7@s.whatsapp.net", "99990001111:7@lid", "Me", {}, {}};
  signal::SignalRepository repo([&]() { return creds; }, keys);
  utils::MemoryCacheStore<std::optional<WAMessage>> cache(std::chrono::minutes(1));

  json::forEachElement(V("process"), [&](yyjson_val* c) {
    const WAMessage msg = messageFromJson(json::get(c, "input"));
    SCOPED_TRACE(msg.key.id);
    EventEmitter ev;
    std::vector<std::string> names;
    std::vector<ChatsUpdate> chats;
    std::vector<MessagesUpdate> updates;
    std::vector<MessagesReaction> reactions;
    std::vector<GroupParticipantsUpdate> parts;
    std::vector<GroupsUpdate> groups;
    ev.on<ChatsUpdate>([&](const ChatsUpdate& e) {
      names.push_back("chats.update");
      chats.push_back(e);
    });
    ev.on<MessagesUpdate>([&](const MessagesUpdate& e) {
      names.push_back("messages.update");
      updates.push_back(e);
    });
    ev.on<MessagesReaction>([&](const MessagesReaction& e) {
      names.push_back("messages.reaction");
      reactions.push_back(e);
    });
    ev.on<GroupParticipantsUpdate>([&](const GroupParticipantsUpdate& e) {
      names.push_back("group-participants.update");
      parts.push_back(e);
    });
    ev.on<GroupsUpdate>([&](const GroupsUpdate& e) {
      names.push_back("groups.update");
      groups.push_back(e);
    });

    utils::ProcessMessageContext ctx;
    ctx.creds = std::make_shared<const auth::AuthCreds>(creds);
    ctx.keyStore = &keys;
    ctx.signalRepository = &repo;
    ctx.ev = &ev;
    ctx.placeholderResendCache = &cache;
    utils::processMessage(msg, ctx);

    std::vector<std::string> expectedNames;
    std::vector<yyjson_val*> data;
    json::forEachElement(json::get(c, "events"), [&](yyjson_val* e) {
      expectedNames.push_back(str(e, "name"));
      data.push_back(json::get(e, "data"));
    });
    ASSERT_EQ(names, expectedNames);
    size_t ci = 0, ui = 0;
    for (size_t i = 0; i < names.size(); i++) {
      yyjson_val* d = data[i];
      if (names[i] == "chats.update") {
        const Chat& chat = chats[ci++].updates.at(0);
        yyjson_val* e = yyjson_arr_get(d, 0);
        EXPECT_EQ(chat.id(), str(e, "id"));
        if (auto* v = json::get(e, "unreadCount")) {
          EXPECT_EQ(chat.unreadcount(), json::getInt(v).value());
        }
        if (auto* v = json::get(e, "conversationTimestamp")) {
          EXPECT_EQ(chat.conversationtimestamp(), json::getInt(v).value());
        }
        if (auto* v = json::get(e, "ephemeralExpiration")) {
          EXPECT_EQ(chat.ephemeralexpiration(), json::getInt(v).value());
        }
        if (auto* v = json::get(e, "ephemeralSettingTimestamp")) {
          EXPECT_EQ(chat.ephemeralsettingtimestamp(), json::getInt(v).value());
        }
        if (auto* v = json::get(e, "readOnly")) {
          EXPECT_EQ(chat.readonly(), json::getBool(v).value());
        }
        if (auto* v = json::get(e, "name")) {
          EXPECT_EQ(chat.name(), json::getString(v).value());
        }
        EXPECT_EQ(chat.messages_size(), json::get(e, "messages") ? 1 : 0);
      } else if (names[i] == "messages.update") {
        const WAMessageUpdate& u = updates[ui++].updates.at(0);
        yyjson_val* e = yyjson_arr_get(d, 0);
        EXPECT_EQ(u.key.id, str(json::get(e, "key"), "id"));
        yyjson_val* up = json::get(e, "update");
        EXPECT_EQ(u.messageDeleted, yyjson_is_null(json::get(up, "message")));
        if (auto* v = json::get(up, "messageStubType")) {
          EXPECT_EQ(u.update.messagestubtype(), json::getInt(v).value());
        }
        if (auto* v = json::get(up, "messageTimestamp")) {
          EXPECT_EQ(u.update.messagetimestamp(), json::getInt(v).value());
        }
        if (auto* v =
                json::get(json::get(json::get(json::get(up, "message"), "editedMessage"), "message"), "conversation")) {
          EXPECT_EQ(u.update.message().editedmessage().message().conversation(), json::getString(v).value());
        }
      } else if (names[i] == "messages.reaction") {
        const MessageReaction& r = reactions.at(0).reactions.at(0);
        yyjson_val* e = yyjson_arr_get(d, 0);
        EXPECT_EQ(r.key.id, str(json::get(e, "key"), "id"));
        EXPECT_EQ(r.key.fromMe, json::getBool(json::get(json::get(e, "key"), "fromMe")).value());
        EXPECT_EQ(r.reaction.text(), str(json::get(e, "reaction"), "text"));
        EXPECT_EQ(r.reaction.key().id(), str(json::get(json::get(e, "reaction"), "key"), "id"));
      } else if (names[i] == "group-participants.update") {
        const auto& p = parts.at(0);
        EXPECT_EQ(p.id, str(d, "id"));
        EXPECT_EQ(p.author, str(d, "author"));
        EXPECT_EQ(p.authorPn, str(d, "authorPn"));
        EXPECT_EQ(p.action, str(d, "action"));
        ASSERT_EQ(p.participants.size(), 1u);
        EXPECT_EQ(p.participants[0].toJson(), json::toText(yyjson_arr_get(json::get(d, "participants"), 0)));
      } else if (names[i] == "groups.update") {
        const GroupMetadata& g = groups.at(0).updates.at(0);
        yyjson_val* e = yyjson_arr_get(d, 0);
        EXPECT_EQ(g.id, str(e, "id"));
        EXPECT_EQ(g.author.value_or(""), str(e, "author"));
        if (auto* v = json::get(e, "subject")) {
          EXPECT_EQ(g.subject.value_or(""), json::getString(v).value());
        }
        if (auto* v = json::get(e, "restrict")) {
          EXPECT_EQ(g.restrict.value_or(false), json::getBool(v).value());
        }
      }
    }
  });
}

TEST(Messages, CleanMessageMatchesBaileys) {
  json::forEachElement(V("clean"), [&](yyjson_val* c) {
    WAMessage m = messageFromJson(json::get(c, "input"));
    utils::cleanMessage(m, "15550001111:7@s.whatsapp.net", "99990001111:7@lid");
    yyjson_val* key = json::get(c, "key");
    EXPECT_EQ(m.key.remoteJid, str(key, "remoteJid"));
    EXPECT_EQ(m.key.participant, str(key, "participant"));
    if (yyjson_val* inner = json::get(c, "innerKey"); yyjson_is_obj(inner)) {
      const proto::MessageKey& k = m.message().reactionmessage().key();
      EXPECT_EQ(k.remotejid(), str(inner, "remoteJid"));
      EXPECT_EQ(k.fromme(), json::getBool(json::get(inner, "fromMe")).value());
      EXPECT_EQ(k.participant(), str(inner, "participant"));
    }
  });
}

TEST(Messages, AppStateKeyJsonIsProtobufjsCompatible) {
  yyjson_val* v = V("appStateKeyJson");
  const Bytes bytes = b64(str(v, "bytes"));
  proto::Message_AppStateSyncKeyData data;
  ASSERT_TRUE(data.ParseFromArray(bytes.data(), static_cast<int>(bytes.size())));
  // same JSON text as JSON.stringify(protobufjs message)
  EXPECT_EQ(utils::protoToJson(data), str(v, "json"));
  proto::Message_AppStateSyncKeyData back;
  ASSERT_TRUE(utils::protoFromJson(str(v, "json"), &back));
  EXPECT_EQ(back.SerializeAsString(), data.SerializeAsString());
}

TEST(Messages, ContentTypeAndNormalization) {
  json::forEachElement(V("contentType"), [&](yyjson_val* c) {
    const Bytes bytes = b64(str(c, "bytes"));
    proto::Message m;
    ASSERT_TRUE(m.ParseFromArray(bytes.data(), static_cast<int>(bytes.size())));
    EXPECT_EQ(utils::getContentType(utils::normalizeMessageContent(&m)), str(c, "type"));
  });
}

TEST(Messages, RandomPadding) {
  for (int i = 0; i < 50; i++) {
    const Bytes msg = crypto::randomBytes(i);
    const Bytes padded = utils::writeRandomPadMax16(msg);
    ASSERT_GT(padded.size(), msg.size());
    ASSERT_LE(padded.size(), msg.size() + 16);
    EXPECT_EQ(utils::unpadRandomMax16(padded), msg);
  }
  EXPECT_THROW((void)utils::unpadRandomMax16({}), std::runtime_error);
  EXPECT_THROW((void)utils::unpadRandomMax16({1, 2, 9}), std::runtime_error);
}

TEST(Messages, ReceiptStatusAndCallStatus) {
  using S = proto::WebMessageInfo_Status;
  EXPECT_EQ(utils::getStatusFromReceiptType(std::nullopt), S::WebMessageInfo_Status_DELIVERY_ACK);
  EXPECT_EQ(utils::getStatusFromReceiptType("read"), S::WebMessageInfo_Status_READ);
  EXPECT_EQ(utils::getStatusFromReceiptType("read-self"), S::WebMessageInfo_Status_READ);
  EXPECT_EQ(utils::getStatusFromReceiptType("played"), S::WebMessageInfo_Status_PLAYED);
  EXPECT_EQ(utils::getStatusFromReceiptType("sender"), S::WebMessageInfo_Status_SERVER_ACK);
  EXPECT_FALSE(utils::getStatusFromReceiptType("retry"));
  EXPECT_EQ(utils::getCallStatusFromNode(BinaryNode{"terminate", {{"reason", "timeout"}}, {}}), "timeout");
  EXPECT_EQ(utils::getCallStatusFromNode(BinaryNode{"offer_notice", {}, {}}), "offer");
  EXPECT_EQ(utils::getCallStatusFromNode(BinaryNode{"whatever", {}, {}}), "ringing");
}

TEST(Messages, RetryManager) {
  std::vector<std::pair<uint64_t, std::function<void()>>> timers;
  std::set<uint64_t> cancelled;
  utils::Scheduler sched{[&](std::chrono::milliseconds, std::function<void()> t) {
                           timers.emplace_back(timers.size() + 1, std::move(t));
                           return static_cast<uint64_t>(timers.size());
                         },
                         [&](uint64_t id) { cancelled.insert(id); }};
  utils::MessageRetryManager m(3, sched);
  proto::Message msg;
  msg.set_conversation("hi");
  m.addRecentMessage("a@s.whatsapp.net", "ID1", msg);
  ASSERT_TRUE(m.getRecentMessage("a@s.whatsapp.net", "ID1"));
  EXPECT_EQ(m.getRecentMessage("a@s.whatsapp.net", "ID1")->message.conversation(), "hi");
  EXPECT_EQ(m.incrementRetryCount("ID1"), 1);
  EXPECT_EQ(m.incrementRetryCount("ID1"), 2);
  EXPECT_FALSE(m.hasExceededMaxRetries("ID1"));
  EXPECT_EQ(m.incrementRetryCount("ID1"), 3);
  EXPECT_TRUE(m.hasExceededMaxRetries("ID1"));
  m.markRetrySuccess("ID1");
  EXPECT_EQ(m.getRetryCount("ID1"), 0);
  EXPECT_FALSE(m.getRecentMessage("a@s.whatsapp.net", "ID1"));

  EXPECT_TRUE(m.shouldRecreateSession("b@s.whatsapp.net", false).recreate);
  EXPECT_FALSE(m.shouldRecreateSession("b@s.whatsapp.net", true).recreate);  // recreated < 1h ago
  EXPECT_TRUE(m.shouldRecreateSession("b@s.whatsapp.net", true, utils::RetryReason::SignalErrorBadMac).recreate);
  EXPECT_TRUE(m.shouldRecreateSession("c@s.whatsapp.net", true).recreate);  // no history

  EXPECT_EQ(m.parseRetryErrorCode("7"), utils::RetryReason::SignalErrorBadMac);
  EXPECT_EQ(m.parseRetryErrorCode("99"), utils::RetryReason::UnknownError);
  EXPECT_FALSE(m.parseRetryErrorCode(""));

  bool fired = false;
  m.schedulePhoneRequest("ID2", [&]() { fired = true; });
  ASSERT_EQ(timers.size(), 1u);
  m.cancelPendingPhoneRequest("ID2");
  EXPECT_TRUE(cancelled.count(1));
  m.schedulePhoneRequest("ID3", [&]() { fired = true; });
  timers.back().second();
  EXPECT_TRUE(fired);

  const Bytes base{1, 2, 3};
  m.saveBaseKey("addr", "ID4", base);
  EXPECT_TRUE(m.hasSameBaseKey("addr", "ID4", base));
  EXPECT_FALSE(m.hasSameBaseKey("addr", "ID4", Bytes{1, 2}));
  m.deleteBaseKey("addr", "ID4");
  EXPECT_FALSE(m.hasSameBaseKey("addr", "ID4", base));
}

TEST(Messages, TtlCacheExpiryAndLru) {
  utils::TtlCache<std::string, int> lru(std::chrono::minutes(1), 2);
  lru.set("a", 1);
  lru.set("b", 2);
  ASSERT_TRUE(lru.get("a"));  // a is now most recent
  lru.set("c", 3);            // evicts b
  EXPECT_TRUE(lru.has("a"));
  EXPECT_FALSE(lru.has("b"));
  EXPECT_TRUE(lru.has("c"));

  utils::TtlCache<std::string, int> ttl(std::chrono::milliseconds(20));
  ttl.set("x", 1);
  EXPECT_TRUE(ttl.has("x"));
  std::this_thread::sleep_for(std::chrono::milliseconds(40));
  EXPECT_FALSE(ttl.has("x"));
}

TEST(Messages, TcTokenStorage) {
  auto mem = std::make_shared<auth::MemoryKeyStore>();
  auth::TransactionalKeyStore keys(mem);
  auth::AuthCreds creds = auth::initAuthCreds();
  signal::SignalRepository repo([&]() { return creds; }, keys);
  repo.lidMapping().storeLIDPNMappings({{"15551234567@s.whatsapp.net", "88880002222@lid"}});

  const std::string now = std::to_string(utils::unixTimestampSeconds());
  BinaryNode result{"notification",
                    {},
                    std::vector<BinaryNode>{binary::node(
                        "tokens", {},
                        std::vector<BinaryNode>{
                            binary::node("token", {{"type", "trusted_contact"}, {"t", now}}, Bytes{7, 7, 7}),
                            binary::node("token", {{"type", "other"}, {"t", now}}, Bytes{1}),
                        })}};
  std::vector<std::string> stored;
  utils::storeTcTokensFromIqResult(result, "15551234567@s.whatsapp.net", keys, repo.lidMapping(),
                                   [&](const std::string& j) { stored.push_back(j); });
  ASSERT_EQ(stored, std::vector<std::string>{"88880002222@lid"});  // stored under the LID
  const auto nodes = utils::buildTcTokenFromJid("15551234567@s.whatsapp.net", keys, repo.lidMapping());
  ASSERT_TRUE(nodes);
  ASSERT_EQ(nodes->size(), 1u);
  EXPECT_EQ((*nodes)[0].tag, "tctoken");
  EXPECT_EQ((*nodes)[0].attrs.at("t"), now);
  EXPECT_EQ(std::get<Bytes>((*nodes)[0].content), (Bytes{7, 7, 7}));

  EXPECT_FALSE(utils::isTcTokenExpired(std::optional<int64_t>(utils::unixTimestampSeconds())));
  EXPECT_TRUE(utils::isTcTokenExpired(std::optional<int64_t>(utils::unixTimestampSeconds() - 40LL * 86400)));
  EXPECT_TRUE(utils::shouldSendNewTcToken(std::nullopt));
  EXPECT_FALSE(utils::shouldSendNewTcToken(utils::unixTimestampSeconds()));

  // index merge keeps order and dedupes
  keys.setOne(auth::KeyType::TcToken, utils::kTcTokenIndexKey,
              utils::buildMergedTcTokenIndexWrite(keys, {"a@lid", "b@lid"}));
  keys.setOne(auth::KeyType::TcToken, utils::kTcTokenIndexKey,
              utils::buildMergedTcTokenIndexWrite(keys, {"b@lid", "c@lid"}));
  EXPECT_EQ(utils::readTcTokenIndex(keys), (std::vector<std::string>{"a@lid", "b@lid", "c@lid"}));
}

// ============================================================== M2d: sending

namespace {
// Same volatile fields the generator clears (random secrets, Date.now()).
std::string scrub(proto::Message m) {
  if (m.has_messagecontextinfo()) m.mutable_messagecontextinfo()->clear_messagesecret();
  if (m.has_pininchatmessage()) m.mutable_pininchatmessage()->clear_sendertimestampms();
  if (m.has_protocolmessage()) {
    m.mutable_protocolmessage()->clear_timestampms();
    if (m.protocolmessage().has_limitsharing())
      m.mutable_protocolmessage()->mutable_limitsharing()->clear_limitsharingsettingtimestamp();
  }
  return m.SerializeAsString();
}

std::string canonical(const std::string& b64bytes) {
  const Bytes b = base64Decode(b64bytes);
  proto::Message m;
  EXPECT_TRUE(m.ParseFromArray(b.data(), static_cast<int>(b.size())));
  return m.SerializeAsString();
}
}  // namespace

TEST(Send, GenerateContentMatchesBaileys) {
  const std::string peer = "15551234567@s.whatsapp.net";
  WAMessageKey target;
  target.remoteJid = peer;
  target.id = "TARGET1";
  const Bytes secret(32, 7);
  std::map<std::string, utils::AnyMessageContent> cases;
  cases["text"].text = "hello world";
  cases["textMentions"].text = "hi @1555";
  cases["textMentions"].mentions = {peer};
  cases["contact"].contacts = std::vector<utils::ContactCard>{{"Bob", "BEGIN:VCARD\nEND:VCARD"}};
  cases["contacts"].contacts = std::vector<utils::ContactCard>{{"A", "a"}, {"B", "b"}};
  cases["contacts"].contactsDisplayName = "2 contacts";
  {
    proto::Message_LocationMessage loc;
    loc.set_degreeslatitude(55.75);
    loc.set_degreeslongitude(37.61);
    loc.set_name("Moscow");
    cases["location"].location = loc;
  }
  {
    proto::Message_ReactionMessage r;
    *r.mutable_key() = target.toProto();
    r.set_text("👍");
    r.set_sendertimestampms(1700000000000);
    cases["react"].react = r;
  }
  cases["delete"].deleteKey = target;
  cases["disappearing"].disappearingMessagesInChat = 86400;
  cases["groupInvite"].groupInvite =
      utils::GroupInviteContent{"CODE", 1700001000, "join", "120363000000000000@g.us", "G"};
  cases["pin"].pin = target;
  cases["pin"].pinType = 1;
  cases["pin"].pinTime = 604800;
  cases["buttonReply"].buttonReply = utils::ButtonReplyContent{"Yes", "y", 0, "plain"};
  cases["templateReply"].buttonReply = utils::ButtonReplyContent{"No", "n", 1, "template"};
  cases["pollMulti"].poll = utils::PollContent{"Q?", {"a", "b", "c"}, 2, false, secret};
  cases["pollSingle"].poll = utils::PollContent{"One?", {"x", "y"}, 1, false, secret};
  cases["pollAnnounce"].poll = utils::PollContent{"Ann", {"x", "y"}, 0, true, secret};
  {
    utils::EventContent e;
    e.name = "Party";
    e.description = "fun";
    e.startDateMs = 1700000000000;
    e.endDateMs = 1700003600000;
    e.messageSecret = secret;
    e.extraGuestsAllowed = true;
    cases["event"].event = e;
  }
  cases["viewOnceText"].text = "secret";
  cases["viewOnceText"].viewOnce = true;
  cases["editText"].text = "fixed";
  cases["editText"].edit = target;
  cases["sharePhone"].sharePhoneNumber = true;
  cases["requestPhone"].requestPhoneNumber = true;
  cases["limitSharing"].limitSharing = true;
  cases["album"].album = std::make_pair(2u, 1u);

  yyjson_val* expected = V("content");
  for (auto& [name, content] : cases) {
    SCOPED_TRACE(name);
    yyjson_val* e = json::get(expected, name.c_str());
    ASSERT_TRUE(e);
    const proto::Message m = utils::generateWAMessageContent(content);
    EXPECT_EQ(scrub(m), canonical(str(e, "bytes"))) << utils::protoToJson(m);
    if (yyjson_val* hs = json::get(e, "hasSecret"); hs && json::getBool(hs).value()) {
      EXPECT_EQ(m.messagecontextinfo().messagesecret().size(), 32u);
    }
  }

  WAMessage src;
  src.key.remoteJid = peer;
  src.key.id = "F1";
  src.mutableMessage()->set_conversation("fwd me");
  EXPECT_EQ(scrub(utils::generateForwardMessageContent(src)), canonical(str(json::get(expected, "forward"), "bytes")));
  WAMessage mine;
  mine.key.remoteJid = peer;
  mine.key.fromMe = true;
  mine.key.id = "F2";
  mine.mutableMessage()->mutable_extendedtextmessage()->set_text("x");
  mine.mutableMessage()->mutable_extendedtextmessage()->mutable_contextinfo()->set_forwardingscore(3);
  mine.mutableMessage()->mutable_extendedtextmessage()->mutable_contextinfo()->set_isforwarded(true);
  EXPECT_EQ(scrub(utils::generateForwardMessageContent(mine)),
            canonical(str(json::get(expected, "forwardMine"), "bytes")));
}

TEST(Send, GenerateFromContentWithQuoteAndEphemeral) {
  WAMessage quoted;
  quoted.key.remoteJid = "120363000000000000@g.us";
  quoted.key.id = "Q1";
  quoted.key.participant = "88880002222@lid";
  quoted.mutableMessage()->mutable_extendedtextmessage()->set_text("original");
  quoted.mutableMessage()->mutable_extendedtextmessage()->mutable_contextinfo()->set_stanzaid("zzz");
  proto::Message reply;
  reply.mutable_extendedtextmessage()->set_text("reply");
  utils::MessageGenerationOptions opts;
  opts.quoted = quoted;
  opts.userJid = "15550001111:7@s.whatsapp.net";
  opts.ephemeralExpiration = 604800;
  opts.messageId = "MID1";
  opts.timestampSec = 1700000000;
  const WAMessage out = utils::generateWAMessageFromContent("15551234567@s.whatsapp.net", reply, opts);

  const Bytes b = base64Decode(str(V("fromContent"), "bytes"));
  proto::WebMessageInfo expected;
  ASSERT_TRUE(expected.ParseFromArray(b.data(), static_cast<int>(b.size())));
  EXPECT_EQ(out.toProto().SerializeAsString(), expected.SerializeAsString())
      << utils::protoToJson(out.toProto()) << "\n"
      << utils::protoToJson(expected);
}

TEST(Send, MessageTypeParticipantHashAndIds) {
  json::forEachElement(V("messageTypes"), [&](yyjson_val* c) {
    const Bytes b = base64Decode(str(c, "bytes"));
    proto::Message m;
    ASSERT_TRUE(m.ParseFromArray(b.data(), static_cast<int>(b.size())));
    EXPECT_EQ(utils::getMessageType(m), str(c, "type"));
  });
  json::forEachElement(V("participantHash"), [&](yyjson_val* c) {
    std::vector<std::string> list;
    json::forEachElement(json::get(c, "list"), [&](yyjson_val* j) { list.push_back(json::getString(j).value()); });
    EXPECT_EQ(utils::generateParticipantHashV2(list), str(c, "hash"));
  });
  const std::string id = utils::generateMessageIDV2("15550001111:7@s.whatsapp.net");
  EXPECT_EQ(id.size(), 22u);
  EXPECT_EQ(id.rfind("3EB0", 0), 0u);
  EXPECT_NE(id, utils::generateMessageIDV2("15550001111:7@s.whatsapp.net"));
  EXPECT_EQ(utils::generateMessageID().size(), 40u);
}

TEST(Send, ReportingTokenMatchesBaileys) {
  uint8_t index = 0;
  json::forEachElement(V("reporting"), [&](yyjson_val* c) {
    const Bytes bytes = base64Decode(str(c, "bytes"));  // may carry trailing padding
    // only the secret is read from the message: gen_messages.mjs uses
    // Buffer.alloc(32, i + 1) for case i
    proto::Message m;
    m.mutable_messagecontextinfo()->set_messagesecret(std::string(32, static_cast<char>(++index)));
    WAMessageKey key;
    key.id = str(c, "id");
    key.fromMe = true;
    key.remoteJid = str(c, "remoteJid");
    const auto node = utils::getMessageReportingToken(bytes, m, key);
    yyjson_val* token = json::get(c, "token");
    if (yyjson_is_null(token)) {
      EXPECT_FALSE(node.has_value());
    } else {
      ASSERT_TRUE(node.has_value());
      const BinaryNode& t = binary::getAllChildren(*node).at(0);
      EXPECT_EQ(t.tag, "reporting_token");
      EXPECT_EQ(t.attrs.at("v"), "2");
      EXPECT_EQ(base64Encode(std::get<Bytes>(t.content)), json::getString(token).value());
    }
  });
}

// ---------------------------------------------------------------- messages.ts helpers

TEST(MessageHelpers, DeviceAndUrlMatchBaileys) {
  // expectations produced by baileys@7.0.0-rc14
  const std::vector<std::pair<std::string, std::string>> devices = {{"3A1234567890ABCDEF12", "ios"},
                                                                    {"3EB0123456789ABCDEF0123", "unknown"},
                                                                    {"ABCDEFGHIJKLMNOPQRSTU", "android"},
                                                                    {"0123456789abcdef0123456789abcdef", "android"},
                                                                    {"3F12", "desktop"},
                                                                    {"ABCDEFGHIJKLMNOPQR", "desktop"},
                                                                    {"XYZ", "unknown"},
                                                                    {"3EB0123456789ABCDEF012", "web"}};
  for (const auto& [id, dev] : devices) EXPECT_EQ(utils::getDevice(id), dev) << id;
  EXPECT_EQ(utils::extractUrlFromText("see https://example.com/a?b=1 now"),
            std::optional<std::string>("https://example.com/a?b=1"));
  EXPECT_EQ(utils::extractUrlFromText("http://no.tls"), std::nullopt);
  EXPECT_EQ(utils::extractUrlFromText("x https://user:pw@evil.com/ y https://ok.org"),
            std::optional<std::string>("https://ok.org"));
}

TEST(MessageHelpers, AggregatesPollVotesAndEventResponses) {
  proto::WebMessageInfo poll;
  auto* pc = poll.mutable_message()->mutable_pollcreationmessagev3();
  pc->set_name("Lunch?");
  pc->add_options()->set_optionname("Pizza");
  pc->add_options()->set_optionname("Sushi");
  auto hash = [](const std::string& s) {
    const Bytes h = crypto::sha256(Bytes(s.begin(), s.end()));
    return std::string(h.begin(), h.end());
  };
  auto vote = [&](const std::string& voter, bool fromMe, std::vector<std::string> options) {
    proto::PollUpdate u;
    u.mutable_pollupdatemessagekey()->set_remotejid(voter);
    u.mutable_pollupdatemessagekey()->set_fromme(fromMe);
    for (const auto& o : options) u.mutable_vote()->add_selectedoptions(o);
    return u;
  };
  utils::updateMessageWithPollUpdate(poll, vote("a@s.whatsapp.net", false, {hash("Pizza")}));
  utils::updateMessageWithPollUpdate(poll, vote("b@s.whatsapp.net", false, {hash("Pizza"), hash("Sushi")}));
  utils::updateMessageWithPollUpdate(poll, vote("", true, {hash("Other")}));
  utils::updateMessageWithPollUpdate(poll, vote("a@s.whatsapp.net", false, {hash("Sushi")}));  // a changes the vote
  utils::updateMessageWithPollUpdate(poll, vote("b@s.whatsapp.net", false, {}));               // b retracts
  const auto votes = utils::getAggregateVotesInPollMessage(poll, "me@s.whatsapp.net");
  ASSERT_EQ(votes.size(), 3u);
  EXPECT_EQ(votes[0].name, "Pizza");
  EXPECT_TRUE(votes[0].voters.empty());
  EXPECT_EQ(votes[1].name, "Sushi");
  EXPECT_EQ(votes[1].voters, std::vector<std::string>{"a@s.whatsapp.net"});
  EXPECT_EQ(votes[2].name, "Unknown");
  EXPECT_EQ(votes[2].voters, std::vector<std::string>{"me@s.whatsapp.net"});

  proto::WebMessageInfo event;
  auto respond = [&](const std::string& who, proto::Message_EventResponseMessage_EventResponseType t) {
    proto::EventResponse r;
    r.mutable_eventresponsemessagekey()->set_remotejid(who);
    r.mutable_eventresponsemessage()->set_response(t);
    utils::updateMessageWithEventResponse(event, r);
  };
  respond("a@s.whatsapp.net", proto::Message_EventResponseMessage_EventResponseType_GOING);
  respond("b@s.whatsapp.net", proto::Message_EventResponseMessage_EventResponseType_MAYBE);
  respond("a@s.whatsapp.net", proto::Message_EventResponseMessage_EventResponseType_NOT_GOING);
  const auto responses = utils::getAggregateResponsesInEventMessage(event);
  ASSERT_EQ(responses.size(), 3u);
  EXPECT_TRUE(responses[0].responders.empty());
  EXPECT_EQ(responses[1].responders, std::vector<std::string>{"a@s.whatsapp.net"});
  EXPECT_EQ(responses[2].responders, std::vector<std::string>{"b@s.whatsapp.net"});

  proto::WebMessageInfo msg;
  proto::Reaction r;
  r.mutable_key()->set_remotejid("a@s.whatsapp.net");
  r.set_text("👍");
  utils::updateMessageWithReaction(msg, r);
  r.set_text("❤️");
  utils::updateMessageWithReaction(msg, r);
  ASSERT_EQ(msg.reactions_size(), 1);
  EXPECT_EQ(msg.reactions(0).text(), "❤️");
  proto::UserReceipt rc;
  rc.set_userjid("a@s.whatsapp.net");
  rc.set_receipttimestamp(1);
  utils::updateMessageWithReceipt(msg, rc);
  rc.clear_receipttimestamp();
  rc.set_readtimestamp(2);
  utils::updateMessageWithReceipt(msg, rc);
  ASSERT_EQ(msg.userreceipt_size(), 1);
  EXPECT_EQ(msg.userreceipt(0).receipttimestamp(), 1);
  EXPECT_EQ(msg.userreceipt(0).readtimestamp(), 2);
}

// ---------------------------------------------------------------- WAM

#include "wam/wam.h"

TEST(Wam, EncodesLikeBaileys) {
  wam::BinaryInfo info;
  info.sequence = 300;
  info.events.push_back(
      {"WamDroppedEvent",
       {{"droppedEventCode", int64_t(5)}, {"droppedEventCount", int64_t(70000)}, {"isFromWamsys", true}},
       {}});
  info.events.push_back({"MetaVerifiedInteraction",
                         {{"businessOwnerJid", std::string("x@s.whatsapp.net")},
                          {"businessOwnerPlatform", int64_t(2)},
                          {"metaVerifiedInteractionAction", int64_t(300)}},
                         {{"appVersion", std::string("2.3000.1")}, {"appIsBetaRelease", false}}});
  info.events.push_back({"WamDroppedEvent",
                         {{"droppedEventCode", 1.5}, {"droppedEventCount", int64_t(-40000)}},
                         {{"appVersion", std::string(300, 'a')}}});
  info.events.push_back({"WamDroppedEvent", {{"droppedEventCode", int64_t(5000000000)}}, {}});
  // baileys@7.0.0-rc14 encodeWAM of the same events
  const std::string expected =
      "V0FNBQEBLAA5BhH/MQEFUQJwEQEAJgOAEQgyLjMwMDAuMRAVOQYT/4EBEHhAcy53aGF0c2FwcC5uZXQxAgJGAywBkBEsAWFhYWFhYWFhYWFhYW"
      "FhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
      "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYW"
      "FhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
      "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYTkGEf9xAQAAAAAAAPg/VgLAY///OQYR/3YBAAAAIF+g8kE=";
  EXPECT_EQ(base64Encode(wam::encodeWAM(info).value()), expected);
  wam::BinaryInfo bad;
  bad.events.push_back({"WamDroppedEvent", {{"droppedEventCode", std::monostate{}}}, {}});
  EXPECT_EQ(wam::encodeWAM(bad).error().statusCode, 400);
}

// ---------------------------------------------------------------- event buffer

#include "utils/event_buffer.h"

namespace {
WAMessageKey mk(const std::string& jid, const std::string& id) {
  WAMessageKey k;
  k.remoteJid = jid;
  k.id = id;
  return k;
}
WAMessage msgAt(const std::string& jid, const std::string& id, uint64_t ts, const std::string& text) {
  WAMessage m;
  m.key = mk(jid, id);
  m.info.set_messagetimestamp(ts);
  m.mutableMessage()->set_conversation(text);
  return m;
}
Chat chatWith(const std::string& id) {
  Chat c;
  c.set_id(id);
  return c;
}
}  // namespace

// The same sequence run through baileys@7.0.0-rc14 makeEventBuffer; the
// expectations are its process() output.
TEST(EventBuffer, MergesLikeBaileys) {
  EventEmitter ev;
  EventBuffer buf(ev, nullptr);
  std::vector<EventBatch> out;
  buf.process([&](const EventBatch& b) { out.push_back(b); });
  std::vector<std::string> order;  // per-event listeners still fire
  ev.on<MessagesUpsert>([&](const MessagesUpsert& u) { order.push_back("upsert:" + u.type); });

  const std::string A = "a@s.whatsapp.net", B = "b@s.whatsapp.net";
  ev.buffer();
  MessagingHistorySet h;
  Chat a = chatWith(A);
  a.set_unreadcount(2);
  h.chats = {a};
  h.contacts = {Contact{.id = "x@s.whatsapp.net", .name = "X"}};
  h.messages = {msgAt(A, "M1", 100, "one")};
  h.syncType = 2;
  h.progress = 10;
  h.isLatest = true;
  ev.emit(h);
  Chat u = chatWith(A);
  u.set_unreadcount(1);
  ev.emit(ChatsUpdate{{u}, {}});
  Chat b1 = chatWith(B);
  b1.set_archived(true);
  ev.emit(ChatsUpdate{{b1}, {}});
  Chat b2 = chatWith(B);
  b2.set_unreadcount(static_cast<uint32_t>(-1));
  ev.emit(ChatsUpdate{{b2}, {}});
  ev.emit(ChatsUpdate{{chatWith(B)}, {ChatUpdateExtras{.unreadCountNull = true}}});
  Chat c = chatWith("c@s.whatsapp.net");
  c.set_name("c");
  ev.emit(ChatsUpsert{{c}});
  Chat d = chatWith("d@s.whatsapp.net");
  d.set_unreadcount(1);
  ev.emit(ChatsUpsert{{d}});
  Chat d2 = chatWith("d@s.whatsapp.net");
  d2.set_unreadcount(2);
  d2.set_pinned(5);
  ev.emit(ChatsUpdate{{d2}, {}});
  ev.emit(MessagesUpsert{{msgAt(B, "M2", 200, "two")}, "notify", std::nullopt});
  WAMessageUpdate st;
  st.key = mk(B, "M2");
  st.update.set_status(proto::WebMessageInfo_Status_SERVER_ACK);
  ev.emit(MessagesUpdate{{st}});
  WAMessageUpdate st3;
  st3.key = mk(B, "M3");
  st3.update.set_status(proto::WebMessageInfo_Status_PENDING);
  ev.emit(MessagesUpdate{{st3}});
  WAMessageUpdate star;
  star.key = mk(B, "M3");
  star.update.set_starred(true);
  ev.emit(MessagesUpdate{{star}});
  auto reaction = [&](const std::string& target, const std::string& rid, const std::string& text) {
    proto::Reaction r;
    r.mutable_key()->set_remotejid("r@s.whatsapp.net");
    r.mutable_key()->set_id(rid);
    r.set_text(text);
    ev.emit(MessagesReaction{{MessageReaction{mk(B, target), r}}});
  };
  reaction("M4", "R1", "x");
  reaction("M4", "R2", "y");
  reaction("M2", "R3", "z");
  proto::UserReceipt r1;
  r1.set_userjid("u@s.whatsapp.net");
  r1.set_readtimestamp(5);
  ev.emit(MessageReceiptUpdate{{MessageUserReceiptUpdate{mk(B, "M2"), r1}}});
  proto::UserReceipt r2;
  r2.set_userjid("u@s.whatsapp.net");
  r2.set_receipttimestamp(6);
  ev.emit(MessageReceiptUpdate{{MessageUserReceiptUpdate{mk(B, "M9"), r2}}});
  ev.emit(ContactsUpdate{{Contact{.id = "x@s.whatsapp.net", .notify = "nx"}}});
  ev.emit(ContactsUpdate{{Contact{.id = "y@s.whatsapp.net", .notify = "ny"}}});
  ev.emit(ContactsUpsert{{Contact{.id = "y@s.whatsapp.net", .name = "Y"}}});
  ev.emit(ContactsUpdate{{Contact{.id = "z@s.whatsapp.net", .notify = "nz"}}});
  GroupMetadata g1;
  g1.id = "g@g.us";
  g1.subject = "s1";
  GroupMetadata g2 = g1;
  g2.subject = "s2";
  g2.announce = true;
  ev.emit(GroupsUpdate{{g1}});
  ev.emit(GroupsUpdate{{g2}});
  ev.emit(ChatsDelete{{"c@s.whatsapp.net"}});
  ev.emit(MessagesUpsert{{msgAt(A, "M1", 999, "one again")}, "append", std::nullopt});
  ev.emit(MessagesDelete{{mk(B, "M3")}, std::nullopt, false});
  EXPECT_TRUE(ev.flush());
  EXPECT_FALSE(ev.flush());
  ev.emit(MessagesUpsert{{msgAt("e@s.whatsapp.net", "M5", 1, "live")}, "notify", std::nullopt});

  ASSERT_EQ(out.size(), 3u);
  // 1: the notify upsert, released early by the "append" one
  ASSERT_TRUE(out[0].messagesUpsert);
  EXPECT_EQ(out[0].messagesUpsert->type, "notify");
  ASSERT_EQ(out[0].messagesUpsert->messages.size(), 1u);
  const WAMessage& m2 = out[0].messagesUpsert->messages[0];
  EXPECT_EQ(m2.key.id, "M2");
  EXPECT_EQ(m2.info.status(), proto::WebMessageInfo_Status_SERVER_ACK);
  ASSERT_EQ(m2.info.reactions_size(), 1);
  EXPECT_EQ(m2.info.reactions(0).text(), "z");
  ASSERT_EQ(m2.info.userreceipt_size(), 1);
  EXPECT_EQ(m2.info.userreceipt(0).readtimestamp(), 5);
  // 2: the flush
  const EventBatch& f = out[1];
  ASSERT_TRUE(f.historySet);
  ASSERT_EQ(f.historySet->chats.size(), 1u);
  EXPECT_EQ(f.historySet->chats[0].unreadcount(), 3u);
  ASSERT_EQ(f.historySet->messages.size(), 1u);
  EXPECT_EQ(f.historySet->messages[0].message().conversation(), "one again");
  EXPECT_EQ(f.historySet->messages[0].info.messagetimestamp(), 100u);  // the first timestamp stays
  ASSERT_EQ(f.historySet->contacts.size(), 1u);
  EXPECT_EQ(f.historySet->contacts[0].name, std::optional<std::string>("X"));
  EXPECT_EQ(f.historySet->contacts[0].notify, std::optional<std::string>("nx"));
  EXPECT_EQ(f.historySet->syncType, std::optional<int>(2));
  EXPECT_EQ(f.historySet->isLatest, std::optional<bool>(true));
  ASSERT_TRUE(f.chatsUpsert);
  ASSERT_EQ(f.chatsUpsert->chats.size(), 1u);
  EXPECT_EQ(f.chatsUpsert->chats[0].id(), "d@s.whatsapp.net");
  EXPECT_EQ(f.chatsUpsert->chats[0].unreadcount(), 3u);
  EXPECT_EQ(f.chatsUpsert->chats[0].pinned(), 5u);
  ASSERT_TRUE(f.chatsUpdate);
  ASSERT_EQ(f.chatsUpdate->updates.size(), 1u);
  EXPECT_EQ(f.chatsUpdate->updates[0].id(), B);
  EXPECT_TRUE(f.chatsUpdate->updates[0].archived());
  EXPECT_FALSE(f.chatsUpdate->updates[0].has_unreadcount());  // -1 neutralized by null
  ASSERT_TRUE(f.chatsDelete);
  EXPECT_EQ(f.chatsDelete->ids, std::vector<std::string>{"c@s.whatsapp.net"});
  EXPECT_FALSE(f.messagesUpsert);
  EXPECT_FALSE(f.messagesUpdate);  // M3's updates went with its delete
  ASSERT_TRUE(f.messagesDelete);
  EXPECT_EQ(f.messagesDelete->keys.at(0).id, "M3");
  ASSERT_TRUE(f.messagesReaction);
  ASSERT_EQ(f.messagesReaction->reactions.size(), 1u);
  EXPECT_EQ(f.messagesReaction->reactions[0].reaction.text(), "y");
  ASSERT_TRUE(f.messageReceiptUpdate);
  ASSERT_EQ(f.messageReceiptUpdate->updates.size(), 1u);
  EXPECT_EQ(f.messageReceiptUpdate->updates[0].key.id, "M9");
  ASSERT_TRUE(f.contactsUpsert);
  ASSERT_EQ(f.contactsUpsert->contacts.size(), 1u);
  EXPECT_EQ(f.contactsUpsert->contacts[0].name, std::optional<std::string>("Y"));
  EXPECT_FALSE(f.contactsUpsert->contacts[0].notify);  // the pending update is dropped, as in Baileys
  ASSERT_TRUE(f.contactsUpdate);
  ASSERT_EQ(f.contactsUpdate->updates.size(), 1u);
  EXPECT_EQ(f.contactsUpdate->updates[0].id, "z@s.whatsapp.net");
  ASSERT_TRUE(f.groupsUpdate);
  EXPECT_EQ(f.groupsUpdate->updates.at(0).subject, std::optional<std::string>("s1"));
  // 3: not buffering any more
  ASSERT_TRUE(out[2].messagesUpsert);
  EXPECT_EQ(out[2].messagesUpsert->messages.at(0).key.id, "M5");
  EXPECT_EQ(order, (std::vector<std::string>{"upsert:notify", "upsert:notify"}));
}

TEST(EventBuffer, ConditionalChatUpdatesWaitForTheirChat) {
  EventEmitter ev;
  EventBuffer buf(ev, nullptr);
  std::vector<ChatsUpdate> updates;
  std::vector<MessagingHistorySet> sets;
  ev.on<ChatsUpdate>([&](const ChatsUpdate& u) { updates.push_back(u); });
  ev.on<MessagingHistorySet>([&](const MessagingHistorySet& s) { sets.push_back(s); });
  // an initial-sync mute: applies only once the chat is known
  auto known = [](const std::string& id) {
    return [id](const BufferedEventData& d) -> std::optional<bool> {
      if (d.historySets.chats.find(id) || d.chatUpserts.find(id)) return true;
      return std::nullopt;
    };
  };
  Chat mute = chatWith("m@s.whatsapp.net");
  mute.set_muteendtime(123);
  ev.buffer();
  ev.emit(ChatsUpdate{{mute}, {ChatUpdateExtras{.conditional = known("m@s.whatsapp.net")}}});
  EXPECT_TRUE(ev.flush());
  EXPECT_TRUE(updates.empty());  // undecided: kept for the next buffer
  ev.buffer();
  MessagingHistorySet h;
  h.chats = {chatWith("m@s.whatsapp.net")};
  ev.emit(h);
  EXPECT_TRUE(ev.flush());
  ASSERT_EQ(sets.size(), 1u);
  ASSERT_EQ(sets[0].chats.size(), 1u);
  EXPECT_EQ(sets[0].chats[0].muteendtime(), 123u);  // absorbed into the history chat
  EXPECT_TRUE(updates.empty());
}

#include "logger.h"

TEST(Logger, CustomSink) {
  std::vector<std::pair<log::Level, std::string>> got;
  const log::Level before = log::level();
  log::setLevel(log::Level::Info);
  log::setSink([&](log::Level l, const std::string& m) { got.emplace_back(l, m); });
  log::debug("hidden");
  log::info("shown");
  log::error("bad");
  log::setSink(nullptr);
  log::setLevel(before);
  ASSERT_EQ(got.size(), 2u);
  EXPECT_EQ(got[0].first, log::Level::Info);
  EXPECT_EQ(got[0].second, "shown");
  EXPECT_EQ(got[1].first, log::Level::Error);
}

TEST(Messages, EventCallCreatesJoinLink) {
  utils::AnyMessageContent c;
  utils::EventContent e;
  e.name = "Standup";
  e.startDateMs = 1700000000999;
  e.call = "audio";
  c.event = e;
  utils::MessageGenerationOptions opts;
  std::string gotType;
  int64_t gotStart = 0;
  opts.getCallLink = [&](const std::string& type, int64_t start) -> std::optional<std::string> {
    gotType = type;
    gotStart = start;
    return "TOKEN";
  };
  auto m = utils::generateWAMessageContent(c, opts);
  EXPECT_EQ(gotType, "audio");
  EXPECT_EQ(gotStart, 1700000000);
  EXPECT_EQ(m.eventmessage().joinlink(), "https://call.whatsapp.com/voice/TOKEN");

  c.event->call = "video";
  EXPECT_EQ(utils::generateWAMessageContent(c, opts).eventmessage().joinlink(),
            "https://call.whatsapp.com/video/TOKEN");
  c.event->call.clear();
  EXPECT_FALSE(utils::generateWAMessageContent(c, opts).eventmessage().has_joinlink());
}

// off() must not return while another thread is still inside the listener:
// the waiter pattern (listener captures locals, off() on timeout) relies on it.
TEST(EventEmitter, OffWaitsForRunningListener) {
  struct Ping {};
  EventEmitter ev;
  std::atomic<bool> entered{false}, release{false}, finished{false};
  const auto id = ev.on<Ping>([&](const Ping&) {
    entered = true;
    while (!release) std::this_thread::yield();
    finished = true;
  });
  std::thread emitter([&] { ev.emit(Ping{}); });
  while (!entered) std::this_thread::yield();
  std::thread releaser([&] {
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    release = true;
  });
  ev.off(id);
  EXPECT_TRUE(finished);  // off() returned only after the call completed
  emitter.join();
  releaser.join();
  int calls = 0;
  ev.on<Ping>([&](const Ping&) { ++calls; });
  ev.emit(Ping{});
  EXPECT_EQ(calls, 1);  // the removed listener is gone for good
}

TEST(EventEmitter, OffFromInsideTheListener) {
  struct Ping {};
  EventEmitter ev;
  int calls = 0;
  EventEmitter::ListenerId id = 0;
  id = ev.on<Ping>([&](const Ping&) {
    ++calls;
    ev.off(id);  // must not wait for itself
  });
  ev.emit(Ping{});
  ev.emit(Ping{});
  EXPECT_EQ(calls, 1);
}
