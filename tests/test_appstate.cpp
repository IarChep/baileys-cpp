// M4: app-state sync + history against vectors produced by Baileys
// (tests/interop/gen_appstate.mjs -> appstate_vectors.json).
#include <gtest/gtest.h>

#include <fstream>
#include <sstream>

#include "json.h"
#include "utils/chat_utils.h"
#include "utils/history.h"
#include "utils/proto_json.h"

using namespace wa;

namespace {

const json::Doc& vectors() {
  static json::Doc doc = json::Doc::parse([] {
    std::ifstream f(std::string(WA_INTEROP_DIR) + "/appstate_vectors.json");
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
  }()).value();
  return doc;
}
yyjson_val* V(const char* key) { return json::get(vectors().root(), key); }
std::string str(yyjson_val* o, const char* k) {
  yyjson_val* v = json::get(o, k);
  return yyjson_is_str(v) ? json::getString(v).value() : std::string();
}
Bytes b64(const std::string& s) { return base64Decode(s); }

std::vector<std::string> jsonStrings(yyjson_val* arr) {
  std::vector<std::string> out;
  json::forEachElement(arr, [&](yyjson_val* v) { out.push_back(json::getString(v).value()); });
  return out;
}

template <class T>
T parse(const std::string& b64bytes) {
  const Bytes b = b64(b64bytes);
  T m;
  EXPECT_TRUE(m.ParseFromArray(b.data(), static_cast<int>(b.size())));
  return m;
}

utils::AppStateKeyFetcher keyFetcher() {
  yyjson_val* k = V("appStateKey");
  const std::string id = str(k, "keyId");
  const Bytes data = b64(str(k, "keyData"));
  return [id, data](const std::string& keyId) -> std::optional<proto::Message_AppStateSyncKeyData> {
    if (keyId != id) return std::nullopt;
    proto::Message_AppStateSyncKeyData d;
    d.set_keydata(std::string(data.begin(), data.end()));
    return d;
  };
}

}  // namespace

TEST(AppState, LtHashMatchesRustBridge) {
  json::forEachElement(V("ltHash"), [&](yyjson_val* c) {
    std::vector<Bytes> sub, add;
    for (const auto& s : jsonStrings(json::get(c, "sub"))) sub.push_back(b64(s));
    for (const auto& s : jsonStrings(json::get(c, "add"))) add.push_back(b64(s));
    EXPECT_EQ(base64Encode(utils::ltHashSubtractThenAdd(b64(str(c, "base")), sub, add)), str(c, "result"));
  });
  // add then subtract the same value is the identity
  const Bytes base(128, 9), v(32, 1);
  EXPECT_EQ(utils::ltHashSubtractThenAdd(utils::ltHashSubtractThenAdd(base, {}, {v}), {v}, {}), base);
}

TEST(AppState, MutationKeysMatchRustBridge) {
  json::forEachElement(V("keys"), [&](yyjson_val* c) {
    const auto k = utils::mutationKeys(b64(str(c, "keyData")));
    EXPECT_EQ(base64Encode(k.indexKey), str(c, "indexKey"));
    EXPECT_EQ(base64Encode(k.valueEncryptionKey), str(c, "valueEncryptionKey"));
    EXPECT_EQ(base64Encode(k.valueMacKey), str(c, "valueMacKey"));
    EXPECT_EQ(base64Encode(k.snapshotMacKey), str(c, "snapshotMacKey"));
    EXPECT_EQ(base64Encode(k.patchMacKey), str(c, "patchMacKey"));
  });
}

TEST(AppState, ChatModificationsMatchBaileys) {
  const std::string jid = "15551234567@s.whatsapp.net", group = "120363000000000000@g.us";
  std::vector<utils::LastMessage> last(2);
  last[0].key.remoteJid = jid;
  last[0].key.id = "L2";
  last[0].messageTimestamp = 1700000200;
  last[1].key.remoteJid = jid;
  last[1].key.fromMe = true;
  last[1].key.id = "L1";
  last[1].messageTimestamp = 1700000100;

  std::map<std::string, std::pair<utils::ChatModification, std::string>> mods;
  mods["mute"].first.mute = 1700086400000;
  mods["unmute"].first.mute = 0;
  mods["archive"].first.archive = true;
  mods["archive"].first.lastMessages = last;
  mods["markRead"].first.markRead = false;
  mods["markRead"].first.lastMessages = last;
  {
    utils::ChatModification::DeleteForMe d;
    d.key.remoteJid = jid;
    d.key.fromMe = true;
    d.key.id = "D1";
    d.timestamp = 1700000300;
    d.deleteMedia = true;
    mods["deleteForMe"].first.deleteForMe = d;
  }
  mods["clear"].first.clear = true;
  mods["clear"].first.lastMessages = last;
  mods["pin"].first.pin = true;
  {
    proto::SyncActionValue_ContactAction c;
    c.set_fullname("Bob Smith");
    c.set_firstname("Bob");
    c.set_lidjid("88880002222@lid");
    mods["contact"].first.contact = c;
  }
  mods["removeContact"].first.contact = std::optional<proto::SyncActionValue_ContactAction>{};
  {
    proto::SyncActionValue_PrivacySettingDisableLinkPreviewsAction a;
    a.set_ispreviewsdisabled(true);
    mods["disableLinkPreviews"].first.disableLinkPreviews = a;
  }
  mods["star"].first.star = utils::ChatModification::Star{{{"S1", true}}, true};
  mods["delete"].first.deleteChat = true;
  mods["delete"].first.lastMessages = last;
  mods["pushName"].first.pushNameSetting = "My Name";
  mods["quickReply"].first.quickReply = utils::ChatModification::QuickReply{"1700000000", "hi", "Hello!", false};
  mods["addLabel"].first.addLabel = utils::ChatModification::Label{"5", "VIP", 3, std::nullopt, false};
  mods["addChatLabel"].first.addChatLabel = "5";
  mods["addChatLabel"].second = group;
  mods["removeChatLabel"].first.removeChatLabel = "5";
  mods["removeChatLabel"].second = group;
  mods["addMessageLabel"].first.addMessageLabel = std::make_pair(std::string("M9"), std::string("5"));
  for (auto& [name, m] : mods)
    if (m.second.empty() && name != "disableLinkPreviews" && name != "pushName" && name != "quickReply") m.second = jid;

  int checked = 0;
  json::forEachElement(V("mods"), [&](yyjson_val* c) {
    const std::string name = str(c, "name");
    SCOPED_TRACE(name);
    ASSERT_TRUE(mods.count(name));
    const auto p = utils::chatModificationToAppPatch(mods[name].first, mods[name].second);
    EXPECT_EQ(p.index, jsonStrings(json::get(c, "index")));
    EXPECT_EQ(p.type, str(c, "type"));
    EXPECT_EQ(p.apiVersion, json::getInt(json::get(c, "apiVersion")).value());
    EXPECT_EQ(static_cast<int>(p.operation), json::getInt(json::get(c, "operation")).value());
    EXPECT_GT(p.syncAction.timestamp(), 0);
    proto::SyncActionValue mine = p.syncAction;
    mine.clear_timestamp();
    EXPECT_EQ(mine.SerializeAsString(), parse<proto::SyncActionValue>(str(c, "syncAction")).SerializeAsString())
        << utils::protoToJson(mine);
    checked++;
  });
  EXPECT_EQ(checked, 18);
}

TEST(AppState, DecodesBaileysPatchesToTheSameState) {
  const auto getKey = keyFetcher();
  json::forEachMember(V("collections"), [&](std::string_view name, yyjson_val* coll) {
    SCOPED_TRACE(std::string(name));
    std::vector<proto::SyncdPatch> patches;
    json::forEachElement(json::get(coll, "patches"),
                         [&](yyjson_val* p) { patches.push_back(parse<proto::SyncdPatch>(str(p, "bytes"))); });
    const auto decoded = utils::decodePatches(std::string(name), patches, {}, getKey, {}, std::nullopt, true);
    yyjson_val* fin = json::get(coll, "final");
    EXPECT_EQ(decoded.state.version, json::getInt(json::get(fin, "version")).value());
    EXPECT_EQ(base64Encode(decoded.state.hash), str(fin, "hash"));
    std::map<std::string, std::string> expected;
    json::forEachMember(json::get(fin, "indexValueMap"),
                        [&](std::string_view k, yyjson_val* v) { expected[std::string(k)] = json::getString(v).value(); });
    std::map<std::string, std::string> got;
    for (const auto& [k, v] : decoded.state.indexValueMap) got[k] = base64Encode(v);
    EXPECT_EQ(got, expected);
    std::vector<std::string> indexes;
    decoded.mutationMap.forEach([&](const utils::ChatMutation& m) { indexes.push_back(m.syncAction.index()); });
    EXPECT_EQ(indexes, jsonStrings(json::get(coll, "mutationIndexes")));

    // a corrupted patch MAC is rejected (the patch is skipped); in regular_low
    // every patch has its own index, so the hash has to differ
    if (name == "regular_low") {
      std::vector<proto::SyncdPatch> bad = patches;
      bad[0].set_patchmac(std::string(32, 'x'));
      const auto partial = utils::decodePatches(std::string(name), bad, {}, getKey, {}, std::nullopt, true);
      EXPECT_NE(base64Encode(partial.state.hash), str(fin, "hash"));
    }
  });
  // no key -> MissingAppStateKeyError (the collection waits for the key)
  yyjson_val* any = json::get(json::get(V("collections"), "regular"), "patches");
  std::vector<proto::SyncdPatch> one{parse<proto::SyncdPatch>(str(yyjson_arr_get(any, 0), "bytes"))};
  EXPECT_THROW((void)utils::decodePatches(
                   "regular", one, {}, [](const std::string&) { return std::nullopt; }, {}, std::nullopt, true),
               utils::MissingAppStateKeyError);
}

TEST(AppState, EncodeThenDecodeRoundTrips) {
  const auto getKey = keyFetcher();
  const std::string keyId = str(V("appStateKey"), "keyId");
  utils::ChatModification pin;
  pin.pin = true;
  utils::ChatModification unpinOther;
  unpinOther.pin = false;
  utils::LTHashState state;
  std::vector<proto::SyncdPatch> patches;
  for (const auto& [mod, jid] : std::vector<std::pair<utils::ChatModification, std::string>>{
           {pin, "1@s.whatsapp.net"}, {pin, "2@s.whatsapp.net"}, {unpinOther, "1@s.whatsapp.net"}}) {
    auto enc = utils::encodeSyncdPatch(utils::chatModificationToAppPatch(mod, jid), keyId, state, getKey);
    enc.patch.mutable_version()->set_version(enc.state.version);
    patches.push_back(enc.patch);
    state = enc.state;
  }
  const auto decoded = utils::decodePatches("regular_low", patches, {}, getKey, {}, std::nullopt, true);
  EXPECT_EQ(decoded.state.hash, state.hash);
  EXPECT_EQ(decoded.state.version, 3);
  EXPECT_EQ(decoded.state.indexValueMap.size(), 2u);  // pin_v1 for two chats (overwritten once)
  EXPECT_EQ(decoded.mutationMap.size(), 2u);
  // state JSON round trip (Baileys' app-state-sync-version shape)
  const auto back = utils::LTHashState::fromJson(state.toJson());
  EXPECT_EQ(back.hash, state.hash);
  EXPECT_EQ(back.version, state.version);
  EXPECT_EQ(back.indexValueMap, state.indexValueMap);
  EXPECT_THROW(
      (void)utils::encodeSyncdPatch(utils::chatModificationToAppPatch(pin, "x@s.whatsapp.net"), "", state, getKey),
      utils::MissingAppStateKeyError);
}

TEST(AppState, SnapshotMatchesBaileys) {
  yyjson_val* s = V("snapshot");
  const auto snap = parse<proto::SyncdSnapshot>(str(s, "bytes"));
  const auto decoded = utils::decodeSyncdSnapshot(str(s, "name"), snap, keyFetcher(), std::nullopt, true);
  EXPECT_EQ(decoded.state.version, json::getInt(json::get(s, "version")).value());
  EXPECT_EQ(base64Encode(decoded.state.hash), str(s, "hash"));
  std::vector<std::string> indexes;
  decoded.mutationMap.forEach([&](const utils::ChatMutation& m) { indexes.push_back(m.syncAction.index()); });
  EXPECT_EQ(indexes, jsonStrings(json::get(s, "mutationIndexes")));
  // below the minimum version: state only, no mutations
  EXPECT_EQ(utils::decodeSyncdSnapshot(str(s, "name"), snap, keyFetcher(), 100, true).mutationMap.size(), 0u);
}

TEST(AppState, SyncActionsEmitTheSameEvents) {
  const auto getKey = keyFetcher();
  // every mutation Baileys decoded, keyed by index
  std::map<std::string, utils::ChatMutation> mutations;
  json::forEachMember(V("collections"), [&](std::string_view name, yyjson_val* coll) {
    std::vector<proto::SyncdPatch> patches;
    json::forEachElement(json::get(coll, "patches"),
                         [&](yyjson_val* p) { patches.push_back(parse<proto::SyncdPatch>(str(p, "bytes"))); });
    utils::decodePatches(std::string(name), patches, {}, getKey, {}, std::nullopt, true)
        .mutationMap.forEach([&](const utils::ChatMutation& m) { mutations[m.syncAction.index()] = m; });
  });

  int checked = 0;
  json::forEachElement(V("syncActions"), [&](yyjson_val* c) {
    const std::vector<std::string> index = jsonStrings(json::get(c, "index"));
    json::Writer w;
    auto* arr = w.array();
    for (const auto& i : index) w.push(arr, w.str(i));
    const std::string key = w.write(arr);
    SCOPED_TRACE(key);
    ASSERT_TRUE(mutations.count(key));
    const bool initial = json::getBool(json::get(c, "initial")).value();

    EventEmitter ev;
    std::vector<std::string> names;
    std::vector<Chat> chats;
    std::vector<WAMessageKey> deleted;
    std::vector<Contact> contacts;
    std::vector<LidMappingUpdate> lids;
    std::vector<WAMessageUpdate> updates;
    std::vector<LabelsEdit> labels;
    std::vector<LabelsAssociation> assoc;
    std::vector<SettingsUpdate> settings;
    std::optional<std::string> newName;
    ev.on<ChatsUpdate>([&](const ChatsUpdate& e) {
      names.push_back("chats.update");
      chats.push_back(e.updates.at(0));
    });
    ev.on<ChatsDelete>([&](const ChatsDelete&) { names.push_back("chats.delete"); });
    ev.on<MessagesDelete>([&](const MessagesDelete& e) {
      names.push_back("messages.delete");
      deleted = e.keys;
    });
    ev.on<ContactsUpsert>([&](const ContactsUpsert& e) {
      names.push_back("contacts.upsert");
      contacts = e.contacts;
    });
    ev.on<LidMappingUpdate>([&](const LidMappingUpdate& e) {
      names.push_back("lid-mapping.update");
      lids.push_back(e);
    });
    ev.on<MessagesUpdate>([&](const MessagesUpdate& e) {
      names.push_back("messages.update");
      updates = e.updates;
    });
    ev.on<LabelsEdit>([&](const LabelsEdit& e) {
      names.push_back("labels.edit");
      labels.push_back(e);
    });
    ev.on<LabelsAssociation>([&](const LabelsAssociation& e) {
      names.push_back("labels.association");
      assoc.push_back(e);
    });
    ev.on<SettingsUpdate>([&](const SettingsUpdate& e) {
      names.push_back("settings.update");
      settings.push_back(e);
    });
    utils::SyncActionContext ctx;
    ctx.ev = &ev;
    ctx.meName = "Old Name";
    ctx.isInitialSync = initial;
    ctx.updateCreds = [&](const std::function<void(auth::AuthCreds&)>& f) {
      auth::AuthCreds creds;
      creds.me = auth::Me{"15550001111:7@s.whatsapp.net", {}, "Old Name", {}, {}};
      f(creds);
      names.push_back("creds.update");
      newName = creds.me->name;
    };
    utils::processSyncAction(mutations[key], ctx);

    std::vector<std::string> expectedNames;
    std::vector<yyjson_val*> data;
    json::forEachElement(json::get(c, "events"), [&](yyjson_val* e) {
      expectedNames.push_back(str(e, "name"));
      data.push_back(json::get(e, "data"));
    });
    ASSERT_EQ(names, expectedNames);
    size_t ci = 0;
    for (size_t i = 0; i < names.size(); i++) {
      yyjson_val* d = data[i];
      if (names[i] == "chats.update") {
        const Chat& chat = chats[ci++];
        yyjson_val* e = yyjson_arr_get(d, 0);
        EXPECT_EQ(chat.id(), str(e, "id"));
        if (yyjson_val* v = json::get(e, "muteEndTime")) {
          EXPECT_EQ(chat.muteendtime(), yyjson_is_null(v) ? 0u : static_cast<uint64_t>(json::getInt(v).value()));
        }
        if (yyjson_val* v = json::get(e, "archived")) {
          EXPECT_EQ(chat.archived(), json::getBool(v).value());
        }
        if (yyjson_val* v = json::get(e, "pinned")) {
          EXPECT_EQ(chat.pinned(), yyjson_is_null(v) ? 0u : static_cast<uint32_t>(json::getInt(v).value()));
        }
        if (yyjson_val* v = json::get(e, "unreadCount")) {
          if (yyjson_is_null(v)) {
            EXPECT_FALSE(chat.has_unreadcount());
          } else EXPECT_EQ(static_cast<int32_t>(chat.unreadcount()), json::getInt(v).value());  // -1 = marked unread
        }
      } else if (names[i] == "messages.delete") {
        yyjson_val* k = yyjson_arr_get(json::get(d, "keys"), 0);
        EXPECT_EQ(deleted.at(0).id, str(k, "id"));
        EXPECT_EQ(deleted.at(0).fromMe, json::getBool(json::get(k, "fromMe")).value());
      } else if (names[i] == "contacts.upsert") {
        yyjson_val* e = yyjson_arr_get(d, 0);
        EXPECT_EQ(contacts.at(0).id, str(e, "id"));
        EXPECT_EQ(contacts.at(0).name.value_or(""), str(e, "name"));
        EXPECT_EQ(contacts.at(0).lid.value_or(""), str(e, "lid"));
        EXPECT_EQ(contacts.at(0).phoneNumber.value_or(""), str(e, "phoneNumber"));
      } else if (names[i] == "lid-mapping.update") {
        EXPECT_EQ(lids.at(0).lid, str(d, "lid"));
        EXPECT_EQ(lids.at(0).pn, str(d, "pn"));
      } else if (names[i] == "messages.update") {
        yyjson_val* e = yyjson_arr_get(d, 0);
        EXPECT_EQ(updates.at(0).key.id, str(json::get(e, "key"), "id"));
        EXPECT_EQ(updates.at(0).update.starred(), json::getBool(json::get(json::get(e, "update"), "starred")).value());
      } else if (names[i] == "labels.edit") {
        EXPECT_EQ(labels.at(0).id, str(d, "id"));
        EXPECT_EQ(labels.at(0).name, str(d, "name"));
        EXPECT_EQ(labels.at(0).color, json::getInt(json::get(d, "color")).value());
      } else if (names[i] == "labels.association") {
        EXPECT_EQ(assoc.at(0).type, str(d, "type"));
        yyjson_val* a = json::get(d, "association");
        EXPECT_EQ(assoc.at(0).associationType, str(a, "type"));
        EXPECT_EQ(assoc.at(0).chatId, str(a, "chatId"));
        EXPECT_EQ(assoc.at(0).labelId, str(a, "labelId"));
        EXPECT_EQ(assoc.at(0).messageId, str(a, "messageId"));
      } else if (names[i] == "settings.update") {
        EXPECT_EQ(settings.at(0).setting, str(d, "setting"));
        EXPECT_EQ(settings.at(0).valueJson, json::toText(json::get(d, "value")));
      } else if (names[i] == "creds.update") {
        EXPECT_EQ(newName, str(json::get(d, "me"), "name"));
      }
    }
    checked++;
  });
  EXPECT_GE(checked, 20);
}

TEST(History, ProcessHistoryMessageMatchesBaileys) {
  yyjson_val* h = V("history");
  const Bytes raw = utils::inflateZlib(b64(str(h, "compressed")));
  proto::HistorySync hs;
  ASSERT_TRUE(hs.ParseFromArray(raw.data(), static_cast<int>(raw.size())));
  const utils::HistoryData got = utils::processHistoryMessage(hs);
  yyjson_val* r = json::get(h, "result");

  std::vector<std::string> chatIds, expectedChatIds;
  for (const auto& c : got.chats) chatIds.push_back(c.id());
  json::forEachElement(json::get(r, "chats"), [&](yyjson_val* c) { expectedChatIds.push_back(str(c, "id")); });
  EXPECT_EQ(chatIds, expectedChatIds);
  size_t i = 0;
  json::forEachElement(json::get(r, "chats"), [&](yyjson_val* c) {
    const Chat& chat = got.chats.at(i++);
    yyjson_val* msgs = json::get(c, "messages");
    ASSERT_EQ(chat.messages_size(), msgs ? static_cast<int>(yyjson_arr_size(msgs)) : 0);
    if (chat.messages_size()) {
      EXPECT_EQ(chat.messages(0).message().key().id(),
                str(json::get(json::get(yyjson_arr_get(msgs, 0), "message"), "key"), "id"));
    }
  });

  std::vector<std::string> contacts, expectedContacts;
  for (const auto& c : got.contacts)
    contacts.push_back(c.id + "|" + c.name.value_or("") + "|" + c.lid.value_or("") + "|" + c.verifiedName.value_or("") +
                       "|" + c.phoneNumber.value_or(""));
  json::forEachElement(json::get(r, "contacts"), [&](yyjson_val* c) {
    expectedContacts.push_back(str(c, "id") + "|" + str(c, "name") + "|" + str(c, "lid") + "|" +
                               str(c, "verifiedName") + "|" + str(c, "phoneNumber"));
  });
  EXPECT_EQ(contacts, expectedContacts);

  std::vector<std::string> ids, expectedIds;
  for (const auto& m : got.messages) ids.push_back(m.key.id);
  json::forEachElement(json::get(r, "messages"),
                       [&](yyjson_val* m) { expectedIds.push_back(str(json::get(m, "key"), "id")); });
  EXPECT_EQ(ids, expectedIds);

  std::vector<std::string> maps, expectedMaps;
  for (const auto& [lid, pn] : got.lidPnMappings) maps.push_back(lid + "=" + pn);
  json::forEachElement(json::get(r, "lidPnMappings"),
                       [&](yyjson_val* m) { expectedMaps.push_back(str(m, "lid") + "=" + str(m, "pn")); });
  EXPECT_EQ(maps, expectedMaps);
  EXPECT_EQ(got.progress, std::optional<uint32_t>(json::getInt(json::get(r, "progress")).value()));
  EXPECT_EQ(got.pastParticipants.size(), yyjson_arr_size(json::get(r, "pastParticipants")));
  EXPECT_EQ(got.lastMessageRecvTimestamps.at("15551234567@s.whatsapp.net"), 1700000200);
}
