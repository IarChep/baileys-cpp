// M2b: USync query/parse, LID mapping store, Signal repository (libsignal.ts).
#include <gtest/gtest.h>

#include "auth/auth_state.h"
#include "auth/prekeys.h"
#include "binary/jid.h"
#include "binary/node_utils.h"
#include "json.h"
#include "signal/repository.h"
#include "socket/usync.h"
#include "wa_proto.h"

using namespace wa;
using binary::BinaryNode;
using binary::node;

namespace {

json::Doc& vectors() {
  static json::Doc d(*auth::readFile(WA_INTEROP_DIR "/vectors.json"));
  return d;
}

Bytes b(std::string_view s) { return Bytes(s.begin(), s.end()); }

// One account: creds + key store + repository, like a socket would hold.
struct Account {
  auth::AuthState state{auth::initAuthCreds(), std::make_shared<auth::MemoryKeyStore>()};
  auth::TransactionalKeyStore keys{state.keys};
  signal::SignalRepository repo{[this]() { return state.creds; }, keys};

  // What the server returns for `encrypt/get key` about this account
  // (one user in <list>), after uploading `count` pre-keys.
  BinaryNode bundleNode(const std::string& jid, uint32_t preKeyId = 1) {
    auth::PreKeyUpdate upd{};
    auto preKeys = auth::getNextPreKeys(state, preKeyId, upd);
    state.creds.nextPreKeyId = upd.nextPreKeyId;
    state.creds.firstUnuploadedPreKeyId = upd.firstUnuploadedPreKeyId;
    std::vector<BinaryNode> user{
        node("registration", {}, binary::encodeBigEndian(state.creds.registrationId)),
        node("type", {}, Bytes{5}),
        node("identity", {}, state.creds.signedIdentityKey.pub),
        auth::xmppSignedPreKey(state.creds.signedPreKey),
        auth::xmppPreKey(preKeys.at(preKeyId), preKeyId),
    };
    return node("iq", {{"type", "result"}},
                std::vector<BinaryNode>{node("list", {}, std::vector<BinaryNode>{node("user", {{"jid", jid}}, user)})});
  }
};

}  // namespace

// ------------------------------------------------------------ addresses

TEST(Repository, SignalAddressesMatchBaileys) {
  json::forEachElement(json::require(vectors().root(), "signalAddresses"), [](yyjson_val* v) {
    const std::string jid = json::getString(json::require(v, "jid"));
    EXPECT_EQ(signal::jidToSignalProtocolAddress(jid).toString(), json::getString(json::require(v, "address"))) << jid;
  });
  json::forEachElement(json::require(vectors().root(), "senderKeyNames"), [](yyjson_val* v) {
    EXPECT_EQ(signal::jidToSignalSenderKeyName(json::getString(json::require(v, "group")),
                                               json::getString(json::require(v, "user")))
                  .toString(),
              json::getString(json::require(v, "name")));
  });
  EXPECT_THROW(signal::jidToSignalProtocolAddress("555:99@s.whatsapp.net"), std::exception);
}

// ------------------------------------------------------------ USync

TEST(USync, BuildsQueryLikeBaileys) {
  socket::USyncQuery q;
  q.withContactProtocol().withDeviceProtocol().withLIDProtocol().withContext("background");
  q.withUser(socket::USyncUser().withPhone("+15551234567"));
  q.withUser(socket::USyncUser().withId("123@s.whatsapp.net").withLid("9@lid"));
  BinaryNode n = q.toNode("sid-1");
  EXPECT_EQ(n.attrs.at("xmlns"), "usync");
  EXPECT_EQ(n.attrs.at("type"), "get");
  const BinaryNode* usync = binary::getChild(n, "usync");
  ASSERT_TRUE(usync);
  EXPECT_EQ(usync->attrs.at("context"), "background");
  EXPECT_EQ(usync->attrs.at("mode"), "query");
  EXPECT_EQ(usync->attrs.at("sid"), "sid-1");
  EXPECT_EQ(usync->attrs.at("last"), "true");
  EXPECT_EQ(usync->attrs.at("index"), "0");
  const auto& query = binary::getAllChildren(*binary::getChild(*usync, "query"));
  ASSERT_EQ(query.size(), 3u);
  EXPECT_EQ(query[1].tag, "devices");
  EXPECT_EQ(query[1].attrs.at("version"), "2");
  const auto users = binary::getChildren(*binary::getChild(*usync, "list"), "user");
  ASSERT_EQ(users.size(), 2u);
  EXPECT_FALSE(users[0]->attrs.count("jid"));  // phone users carry no jid
  EXPECT_EQ(binary::getChildString(*users[0], "contact"), std::optional<std::string>("+15551234567"));
  EXPECT_EQ(users[1]->attrs.at("jid"), "123@s.whatsapp.net");
  EXPECT_EQ(binary::getChild(*users[1], "lid")->attrs.at("jid"), "9@lid");
  EXPECT_FALSE(binary::getChild(*users[1], "devices"));  // no per-user element
}

TEST(USync, AsksAndReadsVerifiedNames) {
  socket::USyncQuery q;
  q.withBusinessProtocol().withMode("full").withContext("background");
  q.withUser(socket::USyncUser().withId("15551234567@s.whatsapp.net"));
  const BinaryNode n = q.toNode("sid-2");
  const BinaryNode* usync = binary::getChild(n, "usync");
  ASSERT_TRUE(usync);
  EXPECT_EQ(usync->attrs.at("mode"), "full");
  const BinaryNode* business = binary::getChild(*binary::getChild(*usync, "query"), "business");
  ASSERT_TRUE(business);
  EXPECT_TRUE(binary::getChild(*business, "verified_name"));

  proto::VerifiedNameCertificate_Details details;
  details.set_verifiedname("Contoso Pizza");
  proto::VerifiedNameCertificate cert;
  cert.set_details(details.SerializeAsString());
  const std::string blob = cert.SerializeAsString();
  BinaryNode reply = node(
      "iq", {{"type", "result"}},
      std::vector<BinaryNode>{node(
          "usync", {},
          std::vector<BinaryNode>{node(
              "list", {},
              std::vector<BinaryNode>{
                  node("user", {{"jid", "15551234567@s.whatsapp.net"}},
                       std::vector<BinaryNode>{node(
                           "business", {},
                           std::vector<BinaryNode>{node("verified_name", {{"v", "1"}}, Bytes(blob.begin(), blob.end()))})}),
                  node("user", {{"jid", "15550000000@s.whatsapp.net"}},  // a person: no certificate
                       std::vector<BinaryNode>{node("business")}),
              })})});
  auto r = q.parseResult(reply);
  ASSERT_TRUE(r);
  ASSERT_EQ(r->list.size(), 2u);
  EXPECT_EQ(r->list[0].verifiedName, std::optional<std::string>("Contoso Pizza"));
  EXPECT_FALSE(r->list[1].verifiedName);
}

TEST(USync, ParsesResult) {
  socket::USyncQuery q;
  q.withContactProtocol().withDeviceProtocol().withLIDProtocol().withStatusProtocol();
  BinaryNode reply = node(
      "iq", {{"type", "result"}},
      std::vector<BinaryNode>{node(
          "usync", {},
          std::vector<BinaryNode>{node(
              "list", {},
              std::vector<BinaryNode>{
                  node(
                      "user", {{"jid", "15551234567@s.whatsapp.net"}},
                      std::vector<BinaryNode>{
                          node("contact", {{"type", "in"}}),
                          node("devices", {},
                               std::vector<BinaryNode>{
                                   node("device-list", {},
                                        std::vector<BinaryNode>{
                                            node("device", {{"id", "0"}}),
                                            node("device", {{"id", "12"}, {"key-index", "3"}}),
                                            node("device", {{"id", "99"}, {"key-index", "4"}, {"is_hosted", "true"}})}),
                                   node("key-index-list", {{"ts", "1700000000"}}, Bytes{1, 2})}),
                          node("lid", {{"val", "123456789@lid"}}),
                          node("status", {{"t", "1690000000"}}, b("hey there")),
                      }),
                  node("user", {{"jid", "15550000000@s.whatsapp.net"}},
                       std::vector<BinaryNode>{node("contact", {{"type", "out"}}), node("status", {{"code", "401"}})}),
              })})});
  auto r = q.parseResult(reply);
  ASSERT_TRUE(r);
  ASSERT_EQ(r->list.size(), 2u);
  const auto& a = r->list[0];
  EXPECT_EQ(a.id, "15551234567@s.whatsapp.net");
  EXPECT_EQ(a.contact, std::optional<bool>(true));
  ASSERT_TRUE(a.devices);
  ASSERT_EQ(a.devices->deviceList.size(), 3u);
  EXPECT_EQ(a.devices->deviceList[1].id, 12u);
  EXPECT_EQ(a.devices->deviceList[1].keyIndex, 3u);
  EXPECT_TRUE(a.devices->deviceList[2].isHosted);
  EXPECT_EQ(a.devices->keyIndex->timestamp, 1700000000);
  EXPECT_EQ(a.lid, std::optional<std::string>("123456789@lid"));
  EXPECT_EQ(a.status->status, std::optional<std::string>("hey there"));
  EXPECT_EQ(r->list[1].contact, std::optional<bool>(false));
  EXPECT_EQ(r->list[1].status->status, std::optional<std::string>(""));  // 401 = hidden
  EXPECT_FALSE(q.parseResult(node("iq", {{"type", "error"}})));
}

// ------------------------------------------------------------ LID mapping

TEST(LidMapping, StoresBothDirectionsAndCarriesDevices) {
  auto inner = std::make_shared<auth::MemoryKeyStore>();
  auth::TransactionalKeyStore keys(inner);
  int usyncCalls = 0;
  signal::LIDMappingStore store(keys, [&](const std::vector<std::string>& pns) {
    ++usyncCalls;
    std::vector<signal::LIDMapping> out;
    for (const auto& pn : pns)
      if (pn == "15550000001@s.whatsapp.net") out.push_back({pn, "999@lid"});
    return out;
  });
  store.storeLIDPNMappings({{"15551234567@s.whatsapp.net", "123456789@lid"}, {"bad@g.us", "1@lid"}});
  EXPECT_EQ(auth::decodeString(*inner->getOne(auth::KeyType::LidMapping, "15551234567")), "123456789");
  EXPECT_EQ(auth::decodeString(*inner->getOne(auth::KeyType::LidMapping, "123456789_reverse")), "15551234567");
  EXPECT_FALSE(inner->getOne(auth::KeyType::LidMapping, "bad"));

  EXPECT_EQ(store.getLIDForPN("15551234567:12@s.whatsapp.net"), std::optional<std::string>("123456789:12@lid"));
  EXPECT_EQ(store.getLIDForPN("15551234567@s.whatsapp.net"), std::optional<std::string>("123456789@lid"));
  EXPECT_EQ(store.getPNForLID("123456789:7@lid"), std::optional<std::string>("15551234567:7@s.whatsapp.net"));
  EXPECT_EQ(store.getPNForLID("123456789@lid"), std::optional<std::string>("15551234567:0@s.whatsapp.net"));
  EXPECT_EQ(usyncCalls, 0);

  // A fresh store (cold cache) reads the key store; unknown PNs go to USync once.
  signal::LIDMappingStore cold(keys, [&](const std::vector<std::string>& pns) {
    ++usyncCalls;
    EXPECT_EQ(pns, (std::vector<std::string>{"15550000001@s.whatsapp.net"}));
    return std::vector<signal::LIDMapping>{{"15550000001@s.whatsapp.net", "999@lid"}};
  });
  auto r = cold.getLIDsForPNs({"15551234567@s.whatsapp.net", "15550000001:3@s.whatsapp.net"});
  ASSERT_EQ(r.size(), 2u);
  EXPECT_EQ(r[0].lid, "123456789@lid");
  EXPECT_EQ(r[1], (signal::LIDMapping{"15550000001:3@s.whatsapp.net", "999:3@lid"}));
  EXPECT_EQ(usyncCalls, 1);
  EXPECT_EQ(auth::decodeString(*inner->getOne(auth::KeyType::LidMapping, "15550000001")), "999");
  EXPECT_FALSE(cold.getLIDForPN("123@lid"));  // not a PN
}

// ------------------------------------------------------------ repository

TEST(Repository, SessionFromBundleThenConversation) {
  Account alice, bob;
  const std::string aliceJid = "15550000001:3@s.whatsapp.net", bobJid = "15550000002:5@s.whatsapp.net";

  signal::parseAndInjectE2ESessions(bob.bundleNode(bobJid), alice.repo);
  EXPECT_TRUE(alice.repo.validateSession(bobJid).exists);
  auto info = alice.repo.getSessionInfo(bobJid);
  ASSERT_TRUE(info);
  EXPECT_EQ(info->registrationId, bob.state.creds.registrationId);
  // Stored under Baileys' address naming.
  EXPECT_TRUE(alice.state.keys->getOne(auth::KeyType::Session, "15550000002.5"));

  auto m1 = alice.repo.encryptMessage(bobJid, b("hello bob"));
  EXPECT_EQ(m1.type, "pkmsg");
  EXPECT_EQ(bob.repo.decryptMessage(aliceJid, m1.type, m1.ciphertext), b("hello bob"));
  EXPECT_FALSE(bob.state.keys->getOne(auth::KeyType::PreKey, "1"));  // one-time pre-key consumed
  // TOFU: Alice's identity was recorded.
  EXPECT_TRUE(bob.state.keys->getOne(auth::KeyType::IdentityKey, "15550000001.3"));

  auto r1 = bob.repo.encryptMessage(aliceJid, b("hi alice"));
  EXPECT_EQ(r1.type, "msg");
  EXPECT_EQ(alice.repo.decryptMessage(bobJid, r1.type, r1.ciphertext), b("hi alice"));
  auto m2 = alice.repo.encryptMessage(bobJid, b("again"));
  EXPECT_EQ(m2.type, "msg");
  EXPECT_EQ(bob.repo.decryptMessage(aliceJid, m2.type, m2.ciphertext), b("again"));

  alice.repo.deleteSession({bobJid});
  EXPECT_FALSE(alice.repo.validateSession(bobJid).exists);
}

TEST(Repository, SessionsLiveUnderLidWhenMappingKnown) {
  Account alice, bob;
  const std::string bobPn = "15550000002@s.whatsapp.net", bobLid = "88888@lid";
  alice.repo.lidMapping().storeLIDPNMappings({{bobPn, bobLid}});
  signal::parseAndInjectE2ESessions(bob.bundleNode(bobPn), alice.repo);
  // PN address resolves to the LID address "88888_1.0".
  EXPECT_FALSE(alice.state.keys->getOne(auth::KeyType::Session, "15550000002.0"));
  EXPECT_TRUE(alice.state.keys->getOne(auth::KeyType::Session, "88888_1.0"));
  EXPECT_TRUE(alice.repo.validateSession(bobLid).exists);
  EXPECT_TRUE(alice.repo.validateSession(bobPn).exists);
}

TEST(Repository, IdentityChangeDropsTheSession) {
  Account alice, bob;
  const std::string aliceJid = "15550000001@s.whatsapp.net", bobJid = "15550000002@s.whatsapp.net";
  signal::parseAndInjectE2ESessions(bob.bundleNode(bobJid), alice.repo);
  auto m = alice.repo.encryptMessage(bobJid, b("first"));
  EXPECT_EQ(bob.repo.decryptMessage(aliceJid, m.type, m.ciphertext), b("first"));

  // Alice reinstalls: new identity, new session to Bob.
  Account alice2;
  signal::parseAndInjectE2ESessions(bob.bundleNode(bobJid, 2), alice2.repo);
  auto m2 = alice2.repo.encryptMessage(bobJid, b("new phone"));
  EXPECT_EQ(bob.repo.decryptMessage(aliceJid, m2.type, m2.ciphertext), b("new phone"));
  EXPECT_EQ(auth::decodeBuffer(*bob.state.keys->getOne(auth::KeyType::IdentityKey, "15550000001.0")),
            crypto::signalPubKey(alice2.state.creds.signedIdentityKey.pub));
}

TEST(Repository, GroupSenderKeys) {
  Account alice, bob;
  const std::string group = "120363000@g.us", aliceJid = "15550000001:3@s.whatsapp.net";
  auto enc = alice.repo.encryptGroupMessage(group, aliceJid, b("hello group"));
  EXPECT_TRUE(alice.repo.hasSenderKey(group, aliceJid));
  // Stored as Buffer(JSON) under Baileys' sender-key name.
  auto stored = alice.state.keys->getOne(auth::KeyType::SenderKey, "120363000@g.us::15550000001::3");
  ASSERT_TRUE(stored);
  EXPECT_NE(stored->find("\"type\":\"Buffer\""), std::string::npos);

  bob.repo.processSenderKeyDistributionMessage(group, aliceJid, enc.senderKeyDistributionMessage);
  EXPECT_EQ(bob.repo.decryptGroupMessage(group, aliceJid, enc.ciphertext), b("hello group"));
  auto enc2 = alice.repo.encryptGroupMessage(group, aliceJid, b("second"));
  // Same sender key; the SKDM advertises the chain's current iteration.
  auto d1 = signal::SenderKeyDistributionMessage::parse(enc.senderKeyDistributionMessage);
  auto d2 = signal::SenderKeyDistributionMessage::parse(enc2.senderKeyDistributionMessage);
  EXPECT_EQ(d1.getId(), d2.getId());
  EXPECT_EQ(d1.getSignatureKey(), d2.getSignatureKey());
  EXPECT_EQ(d1.getIteration(), 0u);
  EXPECT_GT(d2.getIteration(), d1.getIteration());
  EXPECT_EQ(bob.repo.decryptGroupMessage(group, aliceJid, enc2.ciphertext), b("second"));
}

TEST(Repository, MigratesPnSessionsToLid) {
  Account alice, bob;
  const std::string bobPn = "15550000002:5@s.whatsapp.net", bobLid = "88888@lid";
  signal::parseAndInjectE2ESessions(bob.bundleNode(bobPn), alice.repo);
  alice.state.keys->setOne(auth::KeyType::DeviceList, "15550000002", auth::encodeStringArray({"0", "5"}));
  ASSERT_TRUE(alice.state.keys->getOne(auth::KeyType::Session, "15550000002.5"));

  auto r = alice.repo.migrateSession(bobPn, bobLid);
  EXPECT_EQ(r.migrated, 1);
  EXPECT_EQ(r.total, 1);
  EXPECT_FALSE(alice.state.keys->getOne(auth::KeyType::Session, "15550000002.5"));
  EXPECT_TRUE(alice.state.keys->getOne(auth::KeyType::Session, "88888_1.5"));
  // Still usable through the LID JID.
  auto m = alice.repo.encryptMessage("88888:5@lid", b("after migration"));
  EXPECT_EQ(bob.repo.decryptMessage("15550000001@s.whatsapp.net", m.type, m.ciphertext), b("after migration"));
}

TEST(Repository, RetryReceiptBundle) {
  Account bob;
  BinaryNode bundle = bob.bundleNode("x@s.whatsapp.net");
  const BinaryNode& user = binary::getAllChildren(*binary::getChild(bundle, "list"))[0];
  std::vector<BinaryNode> keysContent;
  for (const BinaryNode& c : binary::getAllChildren(user))
    if (c.tag != "registration") keysContent.push_back(c);
  BinaryNode receipt =
      node("receipt", {{"type", "retry"}},
           std::vector<BinaryNode>{*binary::getChild(user, "registration"), node("keys", {}, keysContent)});
  auto parsed = signal::extractE2ESessionFromRetryReceipt(receipt);
  ASSERT_TRUE(parsed);
  EXPECT_EQ(parsed->registrationId, bob.state.creds.registrationId);
  EXPECT_EQ(parsed->identityKey, crypto::signalPubKey(bob.state.creds.signedIdentityKey.pub));
  ASSERT_TRUE(parsed->preKey);
  EXPECT_EQ(parsed->preKey->keyId, 1u);
  EXPECT_FALSE(signal::extractE2ESessionFromRetryReceipt(node("receipt")));
}
