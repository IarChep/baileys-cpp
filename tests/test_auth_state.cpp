// Auth state: Baileys-compatible creds.json / auth folder, key store,
// transactions, pre-key generation.
#include <gtest/gtest.h>
#ifndef _WIN32
#include <sys/stat.h>
#endif

#include <cstdio>
#include <filesystem>

#include "wa_proto.h"
#include "auth/auth_state.h"
#include "auth/prekeys.h"
#include "binary/node_utils.h"
#include "json.h"
#include "signal/session_record.h"

using namespace wa;
using namespace wa::auth;

namespace {

std::string readAll(const std::filesystem::path& p) { return *auth::readFile(p); }

bool jsonEqual(const std::string& a, const std::string& b) {
  json::Doc da = json::Doc::parse(a).value(), db = json::Doc::parse(b).value();
  return yyjson_equals(da.root(), db.root());
}

std::filesystem::path freshDir(const char* name) {
  auto p = std::filesystem::temp_directory_path() / name;
  std::filesystem::remove_all(p);
  std::filesystem::create_directories(p);
  return p;
}

// Writes the auth folder Baileys produced (tests/interop/vectors.json).
std::filesystem::path baileysFolder() {
  static json::Doc vectors = json::Doc::parse(readAll(WA_INTEROP_DIR "/vectors.json")).value();
  auto dir = freshDir("wa_baileys_auth");
  json::forEachMember(json::require(vectors.root(), "authFolder").value(), [&](std::string_view name, yyjson_val* v) {
    writeFileAtomic(dir / std::string(name), json::getString(v).value());
  });
  return dir;
}

bool haveNodeReference() {
  return std::system("node --version > /dev/null 2>&1") == 0 &&
         std::filesystem::exists(WA_INTEROP_DIR "/node_modules/baileys");
}

}  // namespace

TEST(AuthState, LoadsFolderWrittenByBaileys) {
  auto dir = baileysFolder();
  MultiFileAuthState auth(dir);
  const AuthCreds& c = auth.state().creds;
  ASSERT_TRUE(c.me);
  EXPECT_EQ(c.me->id, "15551234567:12@s.whatsapp.net");
  EXPECT_EQ(c.me->lid, std::optional<std::string>("123456789:12@lid"));
  EXPECT_EQ(c.me->name, std::optional<std::string>("Tester"));
  EXPECT_TRUE(c.registered);
  EXPECT_EQ(c.platform, std::optional<std::string>("android"));
  EXPECT_EQ(c.routingInfo, std::optional<Bytes>(Bytes{'r', 'o', 'u', 't', 'i', 'n', 'g', '-', 'i', 'n', 'f', 'o'}));
  EXPECT_EQ(c.nextPreKeyId, 813u);
  EXPECT_EQ(c.myAppStateKeyId, std::optional<std::string>("AAAAAPlT"));
  EXPECT_EQ(c.lastAccountSyncTimestamp, std::optional<int64_t>(1700000000));
  EXPECT_EQ(c.noiseKey.pub.size(), 32u);
  EXPECT_EQ(c.signedPreKey.signature.size(), 64u);
  ASSERT_TRUE(c.account);
  proto::ADVSignedDeviceIdentity account;
  ASSERT_TRUE(account.ParseFromArray(c.account->data(), static_cast<int>(c.account->size())));
  EXPECT_EQ(account.details().size(), 40u);
  EXPECT_EQ(account.accountsignaturekey().size(), 32u);
  ASSERT_EQ(c.signalIdentities.size(), 1u);
  EXPECT_EQ(c.signalIdentities[0].name, "123456789:12@lid");
  EXPECT_EQ(c.signalIdentities[0].identifierKey.size(), 33u);

  SignalKeyStore& keys = *auth.state().keys;
  EXPECT_EQ(decodeKeyPair(*keys.getOne(KeyType::PreKey, "1")).pub.size(), 32u);
  EXPECT_TRUE(keys.getOne(KeyType::PreKey, "812"));
  EXPECT_FALSE(keys.getOne(KeyType::PreKey, "2"));
  EXPECT_EQ(decodeString(*keys.getOne(KeyType::LidMapping, "15551234567")), "123456789");
  EXPECT_EQ(decodeStringArray(*keys.getOne(KeyType::DeviceList, "15551234567")), (std::vector<std::string>{"0", "12"}));
  EXPECT_EQ(decodeBuffer(*keys.getOne(KeyType::IdentityKey, "123456789_1.12")).size(), 33u);
  signal::SessionRecord record = signal::SessionRecord::deserialize(*keys.getOne(KeyType::Session, "bob.1")).value();
  EXPECT_TRUE(record.haveOpenSession());
  std::filesystem::remove_all(dir);
}

TEST(AuthState, CredsJsonRoundTripsToBaileysExactShape) {
  auto dir = baileysFolder();
  const std::string baileysCreds = readAll(dir / "creds.json");
  EXPECT_TRUE(jsonEqual(credsToJson(credsFromJson(baileysCreds)), baileysCreds))
      << credsToJson(credsFromJson(baileysCreds)) << "\nvs\n"
      << baileysCreds;
  std::filesystem::remove_all(dir);
}

TEST(AuthState, ReadsM1CredsFormat) {
  // creds.json as written by the M1 build (plain base64 strings).
  AuthCreds fresh = initAuthCreds();
  const std::string m1 =
      std::string("{\"noiseKey\":{\"private\":\"") + base64Encode(fresh.noiseKey.priv) + "\",\"public\":\"" +
      base64Encode(fresh.noiseKey.pub) + "\"},\"signedIdentityKey\":{\"private\":\"" +
      base64Encode(fresh.signedIdentityKey.priv) + "\",\"public\":\"" + base64Encode(fresh.signedIdentityKey.pub) +
      "\"},\"signedPreKey\":{\"keyId\":1,\"keyPair\":{\"private\":\"" + base64Encode(fresh.signedPreKey.keyPair.priv) +
      "\",\"public\":\"" + base64Encode(fresh.signedPreKey.keyPair.pub) + "\"},\"signature\":\"" +
      base64Encode(fresh.signedPreKey.signature) + "\"},\"registrationId\":42,\"advSecretKey\":\"" +
      fresh.advSecretKey +
      "\",\"registered\":true,\"nextPreKeyId\":1,\"firstUnuploadedPreKeyId\":1,"
      "\"me\":{\"id\":\"1:2@s.whatsapp.net\",\"lid\":\"9:2@lid\"},\"account\":\"CgMBAgM=\","
      "\"signalIdentities\":[{\"identifier\":\"9:2@lid\",\"identifierKey\":\"BQEC\"}]}";
  AuthCreds c = credsFromJson(m1);
  EXPECT_EQ(c.noiseKey.priv, fresh.noiseKey.priv);
  EXPECT_EQ(c.signedPreKey.signature, fresh.signedPreKey.signature);
  EXPECT_EQ(c.registrationId, 42u);
  EXPECT_EQ(c.me->lid, std::optional<std::string>("9:2@lid"));
  EXPECT_EQ(c.account, std::optional<Bytes>(base64Decode("CgMBAgM=")));
  EXPECT_EQ(c.signalIdentities.at(0).name, "9:2@lid");
  EXPECT_EQ(c.pairingEphemeralKeyPair.pub.size(), 32u);  // generated when absent
}

TEST(AuthState, FileKeyStoreNamesPermissionsAndDeletes) {
  auto dir = freshDir("wa_file_keys");
  FileKeyStore store(dir);
  EXPECT_EQ(FileKeyStore::fixFileName("session-1234:5@s.whatsapp.net/x"), "session-1234-5@s.whatsapp.net__x");
  store.setOne(KeyType::Session, "123:4@lid", std::string("{\"a\":1}"));
  const auto path = dir / "session-123-4@lid.json";
  ASSERT_TRUE(std::filesystem::exists(path));
#ifndef _WIN32  // Windows: the file inherits its folder's ACL; there are no mode bits to check.
  struct stat st {};
  ASSERT_EQ(::stat(path.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600u);
#endif
  EXPECT_EQ(store.getOne(KeyType::Session, "123:4@lid"), std::optional<std::string>("{\"a\":1}"));
  store.setOne(KeyType::Session, "123:4@lid", std::nullopt);
  EXPECT_FALSE(std::filesystem::exists(path));
  EXPECT_FALSE(store.getOne(KeyType::Session, "123:4@lid"));
  std::filesystem::remove_all(dir);
}

TEST(AuthState, TransactionsBufferWritesUntilCommit) {
  auto inner = std::make_shared<MemoryKeyStore>();
  TransactionalKeyStore keys(inner);
  keys.setOne("t", "outside", std::string("1"));  // direct write
  EXPECT_TRUE(inner->getOne("t", "outside"));

  keys.transaction(
      [&]() {
        keys.setOne("t", "a", std::string("A"));
        keys.setOne("t", "outside", std::nullopt);
        EXPECT_TRUE(keys.isInTransaction());
        EXPECT_EQ(keys.getOne("t", "a"), std::optional<std::string>("A"));  // read-your-writes
        EXPECT_FALSE(keys.getOne("t", "outside"));
        EXPECT_FALSE(inner->getOne("t", "a"));                                          // not committed yet
        keys.transaction([&]() { keys.setOne("t", "b", std::string("B")); }, "other");  // joins
        EXPECT_FALSE(inner->getOne("t", "b"));
      },
      "k");
  EXPECT_FALSE(keys.isInTransaction());
  EXPECT_EQ(inner->getOne("t", "a"), std::optional<std::string>("A"));
  EXPECT_EQ(inner->getOne("t", "b"), std::optional<std::string>("B"));
  EXPECT_FALSE(inner->getOne("t", "outside"));

  // A throwing transaction commits nothing.
  EXPECT_THROW(keys.transaction(
                   [&]() {
                     keys.setOne("t", "c", std::string("C"));
                     throw std::runtime_error("boom");
                   },
                   "k"),
               std::runtime_error);
  EXPECT_FALSE(inner->getOne("t", "c"));
}

TEST(AuthState, PreKeyNodeMatchesBaileysLayout) {
  AuthState state{initAuthCreds(), std::make_shared<MemoryKeyStore>()};
  PreKeyUpdate update{};
  binary::BinaryNode n = getNextPreKeysNode(state, 30, update);
  EXPECT_EQ(update.nextPreKeyId, 31u);
  EXPECT_EQ(update.firstUnuploadedPreKeyId, 31u);
  EXPECT_EQ(n.attrs.at("xmlns"), "encrypt");
  EXPECT_EQ(n.attrs.at("type"), "set");
  EXPECT_EQ(binary::getChildBuffer(n, "registration"), binary::encodeBigEndian(state.creds.registrationId));
  EXPECT_EQ(binary::getChildBuffer(n, "type"), (Bytes{5}));
  EXPECT_EQ(binary::getChildBuffer(n, "identity"), state.creds.signedIdentityKey.pub);
  auto list = binary::getChildren(*binary::getChild(n, "list"), "key");
  ASSERT_EQ(list.size(), 30u);
  EXPECT_EQ(binary::getChildUInt(*list[0], "id", 3), 1u);
  EXPECT_EQ(binary::getChildUInt(*list[29], "id", 3), 30u);
  const binary::BinaryNode* skey = binary::getChild(n, "skey");
  ASSERT_TRUE(skey);
  EXPECT_EQ(binary::getChildUInt(*skey, "id", 3), 1u);
  EXPECT_EQ(binary::getChildBuffer(*skey, "signature"), state.creds.signedPreKey.signature);
  // Keys were stored; asking again after "upload" generates the next batch.
  EXPECT_TRUE(state.keys->getOne(KeyType::PreKey, "30"));
  state.creds.nextPreKeyId = update.nextPreKeyId;
  state.creds.firstUnuploadedPreKeyId = update.firstUnuploadedPreKeyId;
  binary::BinaryNode next = getNextPreKeysNode(state, 5, update);
  auto list2 = binary::getChildren(*binary::getChild(next, "list"), "key");
  ASSERT_EQ(list2.size(), 5u);
  EXPECT_EQ(binary::getChildUInt(*list2[0], "id", 3), 31u);
  EXPECT_EQ(update.nextPreKeyId, 36u);
}

TEST(AuthState, BaileysReadsFolderWrittenByCpp) {
  if (!haveNodeReference()) GTEST_SKIP() << "node or tests/interop/node_modules missing";
  auto dir = freshDir("wa_cpp_auth");
  {
    // Start from Baileys' folder, load it in C++, and write everything back.
    auto src = baileysFolder();
    MultiFileAuthState from(src);
    MultiFileAuthState to(dir);
    to.state().creds = from.state().creds;
    to.saveCreds();
    for (const auto& [type, id] : std::vector<std::pair<std::string, std::string>>{{KeyType::PreKey, "1"},
                                                                                   {KeyType::LidMapping, "15551234567"},
                                                                                   {KeyType::DeviceList, "15551234567"},
                                                                                   {KeyType::Session, "bob.1"}}) {
      std::string value = *from.state().keys->getOne(type, id);
      // Re-encode through our codecs where we have them.
      if (type == KeyType::PreKey) value = encodeKeyPair(decodeKeyPair(value));
      if (type == KeyType::Session) value = signal::SessionRecord::deserialize(value).value().serialize();
      to.state().keys->setOne(type, id, value);
    }
    std::filesystem::remove_all(src);
  }
  const std::string cmd = "node " WA_INTEROP_DIR "/check_auth_folder.mjs " + dir.string() + " 2>&1";
  FILE* p = popen(cmd.c_str(), "r");
  ASSERT_TRUE(p);
  std::string out;
  char buf[4096];
  while (size_t n = fread(buf, 1, sizeof(buf), p)) out.append(buf, n);
  pclose(p);
  json::Doc seen = json::Doc::parse(out).value();
  MultiFileAuthState ours(dir);
  const AuthCreds& c = ours.state().creds;
  yyjson_val* r = seen.root();
  EXPECT_EQ(json::getString(json::require(json::require(r, "me").value(), "id").value()).value(), c.me->id);
  EXPECT_TRUE(json::getBool(json::require(r, "registered").value()).value());
  EXPECT_EQ(json::getString(json::require(r, "noisePub").value()).value(), base64Encode(c.noiseKey.pub));
  EXPECT_EQ(json::getString(json::require(r, "identityPub").value()).value(), base64Encode(c.signedIdentityKey.pub));
  EXPECT_EQ(json::getString(json::require(r, "signedPreKeySig").value()).value(), base64Encode(c.signedPreKey.signature));
  EXPECT_EQ(json::getString(json::require(r, "routingInfo").value()).value(), base64Encode(*c.routingInfo));
  proto::ADVSignedDeviceIdentity account;
  ASSERT_TRUE(account.ParseFromArray(c.account->data(), static_cast<int>(c.account->size())));
  EXPECT_EQ(json::getString(json::require(r, "accountDetails").value()).value(),
            base64Encode(Bytes(account.details().begin(), account.details().end())));
  EXPECT_EQ(json::getString(json::require(json::require(r, "signalIdentity").value(), "name").value()).value(), "123456789:12@lid");
  EXPECT_EQ(json::getString(json::require(r, "lid").value()).value(), "123456789");
  EXPECT_TRUE(json::getBool(json::require(r, "sessionOpen").value()).value());
  EXPECT_FALSE(json::isNullish(json::require(r, "preKey1Pub").value()));
  std::filesystem::remove_all(dir);
}

TEST(CacheableKeyStore, CachesReadsWritesAndDeletions) {
  struct Counting : auth::MemoryKeyStore {
    int gets = 0;
    auth::KeyValues get(const std::string& type, const std::vector<std::string>& ids) override {
      ++gets;
      return MemoryKeyStore::get(type, ids);
    }
  };
  auto inner = std::make_shared<Counting>();
  inner->setOne("session", "a", "\"A\"");
  auth::CacheableKeyStore store(inner);
  EXPECT_EQ(store.getOne("session", "a"), std::optional<std::string>("\"A\""));
  EXPECT_EQ(store.getOne("session", "a"), std::optional<std::string>("\"A\""));
  EXPECT_EQ(inner->gets, 1);  // second read from the cache
  store.setOne("session", "b", "\"B\"");
  EXPECT_EQ(store.getOne("session", "b"), std::optional<std::string>("\"B\""));
  EXPECT_EQ(inner->gets, 1);
  EXPECT_EQ(inner->getOne("session", "b"), std::optional<std::string>("\"B\""));  // written through
  store.setOne("session", "a", std::nullopt);
  EXPECT_EQ(store.getOne("session", "a"), std::nullopt);
  EXPECT_EQ(inner->gets, 2);  // (the inner check above)
  EXPECT_EQ(store.getOne("session", "missing"), std::nullopt);
  EXPECT_EQ(inner->gets, 3);  // misses are not cached
  store.clear();
  EXPECT_EQ(inner->getOne("session", "b"), std::nullopt);
}
