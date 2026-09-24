// M2c: the message pipeline against vectors produced by Baileys itself
// (tests/interop/gen_messages.mjs -> messages_vectors.json).
#include <gtest/gtest.h>

#include <fstream>
#include <set>
#include <thread>
#include <sstream>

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
  static json::Doc doc(readVectors());
  return doc;
}

yyjson_val* V(const char* key) { return json::get(vectors().root(), key); }

std::string str(yyjson_val* obj, const char* key) {
  yyjson_val* v = json::get(obj, key);
  return yyjson_is_str(v) ? json::getString(v) : std::string();
}

BinaryNode nodeFromJson(yyjson_val* v) {
  BinaryNode n;
  n.tag = str(v, "tag");
  json::forEachMember(json::get(v, "attrs"), [&](std::string_view k, yyjson_val* a) {
    if (yyjson_is_str(a)) n.attrs[std::string(k)] = json::getString(a);
  });
  yyjson_val* content = json::get(v, "content");
  if (yyjson_is_arr(content)) {
    std::vector<BinaryNode> kids;
    json::forEachElement(content, [&](yyjson_val* c) { kids.push_back(nodeFromJson(c)); });
    n.content = std::move(kids);
  } else if (yyjson_is_obj(content)) {
    n.content = json::getBuffer(content);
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
        utils::decodeMessageNode(stanza, meId, meLid);
        ADD_FAILURE() << "expected error: " << json::getString(err);
      } catch (const WaError& e) {
        EXPECT_EQ(e.what(), json::getString(err));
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
    EXPECT_EQ(d.fullMessage.key.fromMe, json::getBool(json::get(key, "fromMe")));
    EXPECT_EQ(d.fullMessage.key.id, str(key, "id"));
    EXPECT_EQ(d.fullMessage.key.participant, str(key, "participant"));
    EXPECT_EQ(d.fullMessage.key.remoteJidAlt, str(key, "remoteJidAlt"));
    EXPECT_EQ(d.fullMessage.key.participantAlt, str(key, "participantAlt"));
    EXPECT_EQ(d.fullMessage.key.remoteJidUsername, str(key, "remoteJidUsername"));
    EXPECT_EQ(d.fullMessage.key.addressingMode, str(key, "addressingMode"));
    EXPECT_EQ(d.fullMessage.key.serverId, str(key, "server_id"));
    EXPECT_EQ(static_cast<int64_t>(d.fullMessage.info.messagetimestamp()),
              json::getInt(json::get(fm, "messageTimestamp")));
    EXPECT_EQ(d.fullMessage.info.pushname(), str(fm, "pushName"));
    EXPECT_EQ(d.fullMessage.category, str(fm, "category"));
    EXPECT_EQ(d.fullMessage.info.broadcast(), json::getBool(json::get(fm, "broadcast")));
    if (yyjson_val* st = json::get(fm, "status")) EXPECT_EQ(d.fullMessage.info.status(), json::getInt(st));
    else EXPECT_FALSE(d.fullMessage.info.has_status());
    n++;
  });
  EXPECT_GE(n, 9);
}

TEST(Messages, AckStanzaMatchesBaileys) {
  json::forEachElement(V("ack"), [&](yyjson_val* c) {
    const BinaryNode in = nodeFromJson(json::get(c, "node"));
    const BinaryNode expected = nodeFromJson(json::get(c, "result"));
    const BinaryNode got = utils::buildAckStanza(in, static_cast<int>(json::getInt(json::get(c, "code"))),
                                                 "15550001111:7@s.whatsapp.net");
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
    json::forEachElement(json::get(c, "selectedOptions"), [&](yyjson_val* o) { expected.push_back(json::getString(o)); });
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
    EXPECT_EQ(resp.response(), json::getInt(json::get(c, "response")));
    EXPECT_EQ(resp.timestampms(), json::getInt(json::get(c, "timestampMs")));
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
  EXPECT_EQ(*m.descTime, json::getInt(json::get(e, "descTime")));
  EXPECT_EQ(*m.creation, json::getInt(json::get(e, "creation")));
  EXPECT_EQ(*m.subjectTime, json::getInt(json::get(e, "subjectTime")));
  EXPECT_EQ(*m.size, json::getInt(json::get(e, "size")));
  EXPECT_EQ(*m.announce, json::getBool(json::get(e, "announce")));
  EXPECT_EQ(*m.restrict, json::getBool(json::get(e, "restrict")));
  EXPECT_EQ(*m.joinApprovalMode, json::getBool(json::get(e, "joinApprovalMode")));
  EXPECT_EQ(*m.memberAddMode, json::getBool(json::get(e, "memberAddMode")));
  EXPECT_EQ(*m.isCommunity, json::getBool(json::get(e, "isCommunity")));
  EXPECT_EQ(*m.ephemeralDuration, json::getInt(json::get(e, "ephemeralDuration")));
  std::vector<std::string> expected;
  json::forEachElement(json::get(g, "participantsJson"), [&](yyjson_val* p) { expected.push_back(json::getString(p)); });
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
  m.key.fromMe = json::getBool(json::get(key, "fromMe"));
  m.key.id = str(key, "id");
  m.key.participant = str(key, "participant");
  m.key.participantAlt = str(key, "participantAlt");
  if (yyjson_val* t = json::get(in, "messageTimestamp")) m.info.set_messagetimestamp(json::getInt(t));
  if (yyjson_val* msg = json::get(in, "message")) {
    EXPECT_TRUE(utils::protoFromJson(json::toText(msg), m.mutableMessage()));
  }
  if (yyjson_val* st = json::get(in, "messageStubType"))
    m.info.set_messagestubtype(static_cast<proto::WebMessageInfo_StubType>(json::getInt(st)));
  json::forEachElement(json::get(in, "messageStubParameters"),
                       [&](yyjson_val* p) { m.info.add_messagestubparameters(json::getString(p)); });
  return m;
}
}  // namespace

TEST(Messages, ProcessMessageEventsMatchBaileys) {
  auto mem = std::make_shared<auth::MemoryKeyStore>();
  auth::TransactionalKeyStore keys(mem);
  auth::AuthCreds creds = auth::initAuthCreds();
  creds.me = auth::Me{"15550001111:7@s.whatsapp.net", "99990001111:7@lid", "Me", {}, {}};
  signal::SignalRepository repo([&]() { return creds; }, keys);
  utils::PlaceholderResendCache cache(std::chrono::minutes(1));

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
    ev.on<ChatsUpdate>([&](const ChatsUpdate& e) { names.push_back("chats.update"); chats.push_back(e); });
    ev.on<MessagesUpdate>([&](const MessagesUpdate& e) { names.push_back("messages.update"); updates.push_back(e); });
    ev.on<MessagesReaction>([&](const MessagesReaction& e) { names.push_back("messages.reaction"); reactions.push_back(e); });
    ev.on<GroupParticipantsUpdate>([&](const GroupParticipantsUpdate& e) {
      names.push_back("group-participants.update");
      parts.push_back(e);
    });
    ev.on<GroupsUpdate>([&](const GroupsUpdate& e) { names.push_back("groups.update"); groups.push_back(e); });

    utils::ProcessMessageContext ctx;
    ctx.creds = creds;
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
        if (auto* v = json::get(e, "unreadCount")) EXPECT_EQ(chat.unreadcount(), json::getInt(v));
        if (auto* v = json::get(e, "conversationTimestamp")) EXPECT_EQ(chat.conversationtimestamp(), json::getInt(v));
        if (auto* v = json::get(e, "ephemeralExpiration")) EXPECT_EQ(chat.ephemeralexpiration(), json::getInt(v));
        if (auto* v = json::get(e, "ephemeralSettingTimestamp"))
          EXPECT_EQ(chat.ephemeralsettingtimestamp(), json::getInt(v));
        if (auto* v = json::get(e, "readOnly")) EXPECT_EQ(chat.readonly(), json::getBool(v));
        if (auto* v = json::get(e, "name")) EXPECT_EQ(chat.name(), json::getString(v));
        EXPECT_EQ(chat.messages_size(), json::get(e, "messages") ? 1 : 0);
      } else if (names[i] == "messages.update") {
        const WAMessageUpdate& u = updates[ui++].updates.at(0);
        yyjson_val* e = yyjson_arr_get(d, 0);
        EXPECT_EQ(u.key.id, str(json::get(e, "key"), "id"));
        yyjson_val* up = json::get(e, "update");
        EXPECT_EQ(u.messageDeleted, yyjson_is_null(json::get(up, "message")));
        if (auto* v = json::get(up, "messageStubType")) EXPECT_EQ(u.update.messagestubtype(), json::getInt(v));
        if (auto* v = json::get(up, "messageTimestamp")) EXPECT_EQ(u.update.messagetimestamp(), json::getInt(v));
        if (auto* v = json::get(json::get(json::get(json::get(up, "message"), "editedMessage"), "message"),
                                "conversation"))
          EXPECT_EQ(u.update.message().editedmessage().message().conversation(), json::getString(v));
      } else if (names[i] == "messages.reaction") {
        const MessageReaction& r = reactions.at(0).reactions.at(0);
        yyjson_val* e = yyjson_arr_get(d, 0);
        EXPECT_EQ(r.key.id, str(json::get(e, "key"), "id"));
        EXPECT_EQ(r.key.fromMe, json::getBool(json::get(json::get(e, "key"), "fromMe")));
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
        if (auto* v = json::get(e, "subject")) EXPECT_EQ(g.subject.value_or(""), json::getString(v));
        if (auto* v = json::get(e, "restrict")) EXPECT_EQ(g.restrict.value_or(false), json::getBool(v));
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
      EXPECT_EQ(k.fromme(), json::getBool(json::get(inner, "fromMe")));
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
  EXPECT_THROW(utils::unpadRandomMax16({}), std::runtime_error);
  EXPECT_THROW(utils::unpadRandomMax16({1, 2, 9}), std::runtime_error);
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
  keys.setOne(auth::KeyType::TcToken, utils::TC_TOKEN_INDEX_KEY,
              utils::buildMergedTcTokenIndexWrite(keys, {"a@lid", "b@lid"}));
  keys.setOne(auth::KeyType::TcToken, utils::TC_TOKEN_INDEX_KEY,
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
  cases["groupInvite"].groupInvite = utils::GroupInviteContent{"CODE", 1700001000, "join", "120363000000000000@g.us", "G"};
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
    if (yyjson_val* hs = json::get(e, "hasSecret"); hs && json::getBool(hs))
      EXPECT_EQ(m.messagecontextinfo().messagesecret().size(), 32u);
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
      << utils::protoToJson(out.toProto()) << "\n" << utils::protoToJson(expected);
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
    json::forEachElement(json::get(c, "list"), [&](yyjson_val* j) { list.push_back(json::getString(j)); });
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
      EXPECT_EQ(base64Encode(std::get<Bytes>(t.content)), json::getString(token));
    }
  });
}

// ---------------------------------------------------------------- messages.ts helpers

TEST(MessageHelpers, DeviceAndUrlMatchBaileys) {
  // expectations produced by baileys@7.0.0-rc14
  const std::vector<std::pair<std::string, std::string>> devices = {
      {"3A1234567890ABCDEF12", "ios"},           {"3EB0123456789ABCDEF0123", "unknown"},
      {"ABCDEFGHIJKLMNOPQRSTU", "android"},      {"0123456789abcdef0123456789abcdef", "android"},
      {"3F12", "desktop"},                       {"ABCDEFGHIJKLMNOPQR", "desktop"},
      {"XYZ", "unknown"},                        {"3EB0123456789ABCDEF012", "web"}};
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
  info.events.push_back({"WamDroppedEvent",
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
  EXPECT_EQ(base64Encode(wam::encodeWAM(info)), expected);
  wam::BinaryInfo bad;
  bad.events.push_back({"WamDroppedEvent", {{"droppedEventCode", std::monostate{}}}, {}});
  EXPECT_THROW(wam::encodeWAM(bad), std::invalid_argument);
}
