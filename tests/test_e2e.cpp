// Offline end-to-end test of the whole M1 flow against a fake WhatsApp server:
//   connect -> Noise XX -> registration payload -> pair-device (QR) ->
//   pair-success (phone-signed ADV identity) -> 515 -> relogin -> success.
//
// The fake server speaks the server side of Noise_XX_25519_AESGCM_SHA256 with a
// test certificate chain; the client pins the test root via
// Config::noiseCertRootKey. Everything else (framing, WABinary, ClientPayload,
// pairing crypto, creds persistence, reconnect decision) is production code.
#include <gtest/gtest.h>
#include <ixwebsocket/IXHttpServer.h>
#include <ixwebsocket/IXWebSocketServer.h>
#include <zlib.h>
#include "fake_wa_server.h"
#include "net_test_util.h"
#include "test_timing.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>

#include "wa_proto.h"
#include "auth/auth_state.h"
#include "auth/validate_connection.h"
#include "binary/binary.h"
#include "binary/jid.h"
#include "binary/node_utils.h"
#include "crypto/cipher.h"
#include "crypto/curve.h"
#include "socket/make_socket.h"
#include "socket/mex.h"
#include "socket/socket.h"
#include "socket/version.h"
#include "utils/chat_utils.h"
#include "utils/generics.h"
#include "utils/image.h"
#include "utils/link_preview.h"
#include "utils/media.h"
#include "utils/messages.h"
#include "wam/wam.h"

using namespace wa;
using namespace std::chrono_literals;
using binary::BinaryNode;

TEST(E2E, PairThenReloginFromDisk) {
  FakeWaServer server(Scenario::Normal);
  const auto folder = tempDir("wa_e2e_auth");
  auth::MultiFileAuthState pairingAuth(folder);

  std::optional<int> reason;
  auto [next, creds] = runPairing(server, pairingAuth, &reason);

  // Pairing connection: registration payload, QR, verified pairing, 515 restart.
  EXPECT_EQ(next, socket::NextAction::Reconnect);
  EXPECT_EQ(reason, socket::kRestartRequired);
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    ASSERT_TRUE(server.registration.has_value());
    EXPECT_FALSE(server.registration->passive());
    EXPECT_EQ(server.registration->devicepairingdata().eident(), toStr(creds.signedIdentityKey.pub));
    EXPECT_TRUE(server.pairDeviceAcked);
    EXPECT_TRUE(server.deviceSignatureValid);
    EXPECT_EQ(server.replyKeyIndex, "3");
  }
  EXPECT_TRUE(creds.registered);
  ASSERT_TRUE(creds.me.has_value());
  EXPECT_EQ(creds.me->id, FakeWaServer::kJid);
  EXPECT_EQ(creds.me->lid, std::optional<std::string>(FakeWaServer::kLid));
  EXPECT_EQ(creds.platform, std::optional<std::string>("android"));
  ASSERT_EQ(creds.signalIdentities.size(), 1u);
  EXPECT_EQ(creds.signalIdentities[0].name, FakeWaServer::kLid);
  EXPECT_EQ(creds.signalIdentities[0].deviceId, 0u);

  // Relogin exactly like main(): a fresh auth state read back from the folder.
  auth::MultiFileAuthState auth(folder);
  const auth::AuthCreds& loaded = auth.state().creds;
  EXPECT_TRUE(loaded.registered);
  EXPECT_EQ(loaded.me->id, FakeWaServer::kJid);
  EXPECT_EQ(loaded.account, creds.account);

  Updates up;
  {
    socket::WASocket sock(testConfig(server), auth.state());
    sock.ev.on<socket::CredsUpdate>([&](const socket::CredsUpdate&) { auth.saveCreds(); });
    sock.ev.on<socket::ConnectionUpdate>(std::ref(up));
    sock.connect();
    // "open" is emitted after pre-keys, passive/active and digest are done.
    // The first login writes 812 pre-key files, each synced to disk, which a
    // busy disk (a parallel ctest right after a build) can stretch past 10 s.
    EXPECT_TRUE(up.waitFor([&] { return up.open; }, wa::test::scaled(60s))) << "relogin never reached open";
    EXPECT_TRUE(up.qrs.empty());  // no QR on relogin
    EXPECT_EQ(sock.creds().me->lid, std::optional<std::string>("123456789@lid"));
  }
  // Server said 0 pre-keys -> INITIAL_PREKEY_COUNT uploaded and persisted.
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    EXPECT_EQ(server.uploadedPreKeys, socket::kInitialPreKeyCount);
    EXPECT_TRUE(server.gotDigest);
  }
  auth::MultiFileAuthState reread(folder);
  EXPECT_EQ(reread.state().creds.nextPreKeyId, socket::kInitialPreKeyCount + 1);
  EXPECT_EQ(reread.state().creds.firstUnuploadedPreKeyId, socket::kInitialPreKeyCount + 1);
  EXPECT_TRUE(std::filesystem::exists(folder / "pre-key-1.json"));
  EXPECT_TRUE(std::filesystem::exists(folder / "pre-key-812.json"));
  EXPECT_EQ(reread.state().creds.me->lid, std::optional<std::string>("123456789@lid"));
  std::lock_guard<std::mutex> lk(server.mtx_);
  ASSERT_TRUE(server.login.has_value());
  EXPECT_TRUE(server.login->passive());
  EXPECT_EQ(server.login->username(), 15551234567ull);
  EXPECT_EQ(server.login->device(), 12u);
  EXPECT_FALSE(server.login->has_devicepairingdata());
  EXPECT_TRUE(server.gotActiveIq);
  EXPECT_EQ(server.connections, 2);
  std::filesystem::remove_all(folder);
}

TEST(E2E, BadPairingHmacIsFatalAndNotPersisted) {
  FakeWaServer server(Scenario::BadHmac);
  const auto folder = tempDir("wa_e2e_badhmac");
  auth::MultiFileAuthState auth(folder);
  std::optional<int> reason;
  auto [next, creds] = runPairing(server, auth, &reason);
  EXPECT_EQ(next, socket::NextAction::Exit);
  EXPECT_FALSE(creds.registered);
  EXPECT_FALSE(std::filesystem::exists(folder / "creds.json"));
  std::filesystem::remove_all(folder);
}

TEST(E2E, LoggedOutFailureStopsReconnecting) {
  FakeWaServer server(Scenario::LoggedOut);
  auth::AuthState state{auth::initAuthCreds(), std::make_shared<auth::MemoryKeyStore>()};
  state.creds.me = auth::Me{.id = FakeWaServer::kJid};
  state.creds.registered = true;
  socket::WASocket sock(testConfig(server), state);
  sock.connect();
  EXPECT_EQ(sock.waitForClose(), socket::NextAction::Exit);
  EXPECT_EQ(sock.lastDisconnectReason(), socket::kLoggedOut);
}

// Config::ipFamily reaches the WebSocket: under V6 the fake server's IPv4 address is refused
// before any packet; under V4 the connection goes through (and the server logs it out).
TEST(E2E, IpFamilyReachesTheWebSocket) {
  FakeWaServer server(Scenario::LoggedOut);
  auth::AuthState state{auth::initAuthCreds(), std::make_shared<auth::MemoryKeyStore>()};
  state.creds.me = auth::Me{.id = FakeWaServer::kJid};
  state.creds.registered = true;
  auth::Config cfg = testConfig(server);
  cfg.ipFamily = net::IpFamily::V6;
  {
    socket::WASocket sock(cfg, state);
    sock.connect();
    (void)sock.waitForClose();
    EXPECT_NE(sock.lastDisconnectReason(), std::optional<int>(socket::kLoggedOut));
    EXPECT_EQ(sock.connectTimings().tcpMs, -1);
  }
  cfg.ipFamily = net::IpFamily::V4;
  {
    socket::WASocket sock(cfg, state);
    sock.connect();
    EXPECT_EQ(sock.waitForClose(), socket::NextAction::Exit);
    EXPECT_EQ(sock.lastDisconnectReason(), std::optional<int>(socket::kLoggedOut));
    EXPECT_GE(sock.connectTimings().tcpMs, 0);
  }
}

TEST(E2E, WrongCertRootIsFatal) {
  FakeWaServer server(Scenario::Normal);
  auth::Config cfg = testConfig(server);
  cfg.noiseCertRootKey = crypto::generateKeyPair().pub;  // not the server's root
  auth::AuthState state{auth::initAuthCreds(), std::make_shared<auth::MemoryKeyStore>()};
  socket::WASocket sock(cfg, state);
  sock.connect();
  EXPECT_EQ(sock.waitForClose(), socket::NextAction::Exit);
}

TEST(Socket, DisconnectPolicy) {
  EXPECT_EQ(socket::actionForDisconnect(515), socket::NextAction::Reconnect);
  EXPECT_EQ(socket::actionForDisconnect(428), socket::NextAction::Reconnect);
  EXPECT_EQ(socket::actionForDisconnect(408), socket::NextAction::Reconnect);
  EXPECT_EQ(socket::actionForDisconnect(500), socket::NextAction::Reconnect);
  EXPECT_EQ(socket::actionForDisconnect(401), socket::NextAction::Exit);
  EXPECT_EQ(socket::actionForDisconnect(440), socket::NextAction::Exit);
  EXPECT_EQ(socket::actionForDisconnect(405), socket::NextAction::Exit);
}

TEST(Socket, StreamErrorCodes) {
  EXPECT_EQ(socket::statusCodeFromStreamError({"stream:error", {{"code", "515"}}, std::monostate{}}), 515);
  EXPECT_EQ(socket::statusCodeFromStreamError(
                {"stream:error", {}, std::vector<BinaryNode>{{"conflict", {{"type", "replaced"}}, std::monostate{}}}}),
            440);
  EXPECT_EQ(socket::statusCodeFromStreamError({"stream:error", {}, std::monostate{}}), 500);
}

TEST(Version, ParsesSwJsClientRevision) {
  EXPECT_EQ(socket::parseWaWebVersion(R"(foo,"client_revision":1043857760,bar)"),
            (std::array<int, 3>{2, 3000, 1043857760}));
  EXPECT_EQ(socket::parseWaWebVersion(R"(x={\"client_revision\": 1012345678})"),
            (std::array<int, 3>{2, 3000, 1012345678}));
  EXPECT_FALSE(socket::parseWaWebVersion("no revision here").has_value());
  EXPECT_EQ(socket::parseBaileysDefaultsVersion("import x\n\nconst version = [2, 3000, 1027934701]\n"),
            (std::array<int, 3>{2, 3000, 1027934701}));
  EXPECT_FALSE(socket::parseBaileysDefaultsVersion("nothing").has_value());
  EXPECT_TRUE(socket::isWABusinessPlatform("smba"));
  EXPECT_FALSE(socket::isWABusinessPlatform("android"));
}

// ---------------------------------------------------------------- M2c: receiving

TEST(E2E, ReceivesMessagesReceiptsNotificationsAndCalls) {
  FakeWaServer server(Scenario::Normal);
  const auto folder = tempDir("wa_e2e_messages");
  {
    auth::MultiFileAuthState pairingAuth(folder);
    runPairing(server, pairingAuth);
  }
  auth::MultiFileAuthState auth(folder);
  MessageEvents events;
  auto sock = socket::makeWASocket(testConfig(server), auth.state());
  sock->ev.on<socket::CredsUpdate>([&](const socket::CredsUpdate&) { auth.saveCreds(); });
  events.attach(*sock);
  sock->connect();
  ASSERT_TRUE(events.waitFor([&] { return events.open; })) << "never reached open";
  std::optional<signal::PreKeyBundle> bundle;
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    bundle = server.clientBundle;
  }
  ASSERT_TRUE(bundle.has_value());

  const std::string peerJid = "15550009999@s.whatsapp.net";
  const std::string group = "120363000000000000@g.us";
  Peer peer;
  peer.repo.injectE2ESession(FakeWaServer::kJid, *bundle);

  // ---- 1:1 pkmsg ----
  proto::Message hello;
  hello.set_conversation("hello from peer");
  auto enc = peer.repo.encryptMessage(FakeWaServer::kJid, peer.encode(hello));
  EXPECT_EQ(enc.type, "pkmsg");
  server.deliver({"message",
                  {{"from", peerJid}, {"id", "MSG1"}, {"t", "1700000100"}, {"type", "text"}, {"notify", "Peer"}},
                  std::vector<BinaryNode>{encNode(enc.type, enc.ciphertext)}});
  ASSERT_TRUE(events.waitFor([&] { return events.upsertWithId("MSG1") != nullptr && !events.contacts.empty(); }))
      << "MSG1 not upserted";
  {
    std::lock_guard<std::mutex> lk(events.m);
    const WAMessage* m = events.upsertWithId("MSG1");
    EXPECT_EQ(m->message().conversation(), "hello from peer");
    EXPECT_EQ(m->key.remoteJid, peerJid);
    EXPECT_FALSE(m->key.fromMe);
    EXPECT_EQ(m->info.pushname(), "Peer");
    EXPECT_EQ(events.upserts.front().type, "notify");
    ASSERT_FALSE(events.contacts.empty());
    EXPECT_EQ(events.contacts.front().updates.at(0).notify, std::optional<std::string>("Peer"));
  }
  // delivery receipt ("inactive": we never sent an available presence)
  auto receipt =
      server.waitForNode([&](const BinaryNode& n) { return n.tag == "receipt" && binary::attrOr(n, "id") == "MSG1"; });
  ASSERT_TRUE(receipt);
  EXPECT_EQ(binary::attrOr(*receipt, "to"), peerJid);
  EXPECT_EQ(binary::attrOr(*receipt, "type"), "inactive");

  // ---- a second message on the same session ----
  proto::Message second;
  second.set_conversation("second");
  enc = peer.repo.encryptMessage(FakeWaServer::kJid, peer.encode(second));
  server.deliver({"message",
                  {{"from", peerJid}, {"id", "MSG2"}, {"t", "1700000101"}, {"type", "text"}},
                  std::vector<BinaryNode>{encNode(enc.type, enc.ciphertext)}});
  ASSERT_TRUE(events.waitFor([&] { return events.upsertWithId("MSG2") != nullptr; }));

  // ---- group: sender key distribution (pkmsg) + skmsg ----
  proto::Message groupText;
  groupText.set_conversation("hi group");
  auto genc = peer.repo.encryptGroupMessage(group, peerJid, peer.encode(groupText));
  proto::Message skdmMsg;
  skdmMsg.mutable_senderkeydistributionmessage()->set_groupid(group);
  skdmMsg.mutable_senderkeydistributionmessage()->set_axolotlsenderkeydistributionmessage(
      std::string(genc.senderKeyDistributionMessage.begin(), genc.senderKeyDistributionMessage.end()));
  auto skdmEnc = peer.repo.encryptMessage(FakeWaServer::kJid, peer.encode(skdmMsg));
  server.deliver(
      {"message",
       {{"from", group}, {"participant", peerJid}, {"id", "GRP1"}, {"t", "1700000102"}, {"type", "text"}},
       std::vector<BinaryNode>{encNode(skdmEnc.type, skdmEnc.ciphertext), encNode("skmsg", genc.ciphertext)}});
  ASSERT_TRUE(events.waitFor([&] { return events.upsertWithId("GRP1") != nullptr; }));
  {
    std::lock_guard<std::mutex> lk(events.m);
    const WAMessage* m = events.upsertWithId("GRP1");
    EXPECT_EQ(m->message().conversation(), "hi group");
    EXPECT_EQ(m->key.remoteJid, group);
    EXPECT_EQ(m->key.participant, peerJid);
  }
  receipt =
      server.waitForNode([&](const BinaryNode& n) { return n.tag == "receipt" && binary::attrOr(n, "id") == "GRP1"; });
  ASSERT_TRUE(receipt);
  EXPECT_EQ(binary::attrOr(*receipt, "to"), group);
  EXPECT_EQ(binary::attrOr(*receipt, "participant"), peerJid);

  // ---- undecryptable: retry receipt + NACK 500, CIPHERTEXT stub upserted ----
  server.deliver({"message",
                  {{"from", "15550008888@s.whatsapp.net"}, {"id", "BAD1"}, {"t", "1700000103"}},
                  std::vector<BinaryNode>{encNode("msg", Bytes(40, 0x33))}});
  auto retry = server.waitForNode([&](const BinaryNode& n) {
    return n.tag == "receipt" && binary::attrOr(n, "type") == "retry" && binary::attrOr(n, "id") == "BAD1";
  });
  ASSERT_TRUE(retry);
  const BinaryNode* retryChild = binary::getChild(*retry, "retry");
  ASSERT_TRUE(retryChild);
  EXPECT_EQ(binary::attrOr(*retryChild, "count"), "1");
  EXPECT_EQ(binary::attrOr(*retryChild, "t"), "1700000103");
  EXPECT_TRUE(binary::getChild(*retry, "registration"));
  EXPECT_FALSE(binary::getChild(*retry, "keys"));  // first retry: no key bundle
  auto nack = server.waitForNode([&](const BinaryNode& n) { return isAckFor(n, "message", "BAD1"); });
  ASSERT_TRUE(nack);
  EXPECT_EQ(binary::attrOr(*nack, "error"), "500");
  ASSERT_TRUE(events.waitFor([&] { return events.upsertWithId("BAD1") != nullptr; }));
  {
    std::lock_guard<std::mutex> lk(events.m);
    EXPECT_EQ(events.upsertWithId("BAD1")->info.messagestubtype(), proto::WebMessageInfo_StubType_CIPHERTEXT);
  }

  // ---- delivery receipt for a message we sent ----
  server.deliver({"receipt", {{"from", peerJid}, {"id", "OUT1"}, {"t", "1700000104"}}, std::monostate{}});
  ASSERT_TRUE(server.waitForNode([&](const BinaryNode& n) { return isAckFor(n, "receipt", "OUT1"); }));
  ASSERT_TRUE(events.waitFor([&] {
    for (const auto& u : events.updates)
      for (const auto& x : u.updates)
        if (x.key.id == "OUT1") return true;
    return false;
  }));
  {
    std::lock_guard<std::mutex> lk(events.m);
    for (const auto& u : events.updates)
      for (const auto& x : u.updates)
        if (x.key.id == "OUT1") {
          EXPECT_TRUE(x.key.fromMe);
          EXPECT_EQ(x.update.status(), proto::WebMessageInfo_Status_DELIVERY_ACK);
          EXPECT_EQ(x.update.messagetimestamp(), 1700000104u);
        }
  }

  // ---- pre-key count low -> upload MIN_PREKEY_COUNT more ----
  server.deliver({"notification",
                  {{"from", "@s.whatsapp.net"}, {"type", "encrypt"}, {"id", "N1"}, {"t", "1700000105"}},
                  std::vector<BinaryNode>{binary::node("count", {{"value", "2"}})}});
  ASSERT_TRUE(server.waitForNode([&](const BinaryNode& n) { return isAckFor(n, "notification", "N1"); }));
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    ASSERT_GE(server.preKeyUploads.size(), 2u);
    EXPECT_EQ(server.preKeyUploads.back(), socket::kMinPreKeyCount);
  }

  // ---- group subject change ----
  server.deliver(
      {"notification",
       {{"from", group}, {"type", "w:gp2"}, {"id", "N2"}, {"participant", "88880002222@lid"}, {"t", "1700000106"}},
       std::vector<BinaryNode>{binary::node("subject", {{"subject", "Renamed"}})}});
  ASSERT_TRUE(server.waitForNode([&](const BinaryNode& n) { return isAckFor(n, "notification", "N2"); }));
  ASSERT_TRUE(events.waitFor([&] { return !events.groups.empty() && events.upsertWithId("N2") != nullptr; }));
  {
    std::lock_guard<std::mutex> lk(events.m);
    const GroupMetadata& g = events.groups.front().updates.at(0);
    EXPECT_EQ(g.id, group);
    EXPECT_EQ(g.subject, std::optional<std::string>("Renamed"));
    EXPECT_EQ(g.author, std::optional<std::string>("88880002222@lid"));
    const WAMessage* stub = events.upsertWithId("N2");
    ASSERT_TRUE(stub);
    EXPECT_EQ(stub->info.messagestubtype(), proto::WebMessageInfo_StubType_GROUP_CHANGE_SUBJECT);
  }

  // ---- incoming call offer ----
  server.deliver(
      {"call",
       {{"from", peerJid}, {"id", "CALL1"}, {"t", "1700000107"}},
       std::vector<BinaryNode>{BinaryNode{
           "offer", {{"call-id", "c-1"}, {"call-creator", peerJid}}, std::vector<BinaryNode>{binary::node("video")}}}});
  ASSERT_TRUE(server.waitForNode([&](const BinaryNode& n) { return isAckFor(n, "call", "CALL1"); }));
  ASSERT_TRUE(events.waitFor([&] { return !events.calls.empty(); }));
  {
    std::lock_guard<std::mutex> lk(events.m);
    const WACallEvent& call = events.calls.front().calls.at(0);
    EXPECT_EQ(call.status, "offer");
    EXPECT_EQ(call.id, "c-1");
    EXPECT_EQ(call.from, peerJid);
    EXPECT_EQ(call.isVideo, std::optional<bool>(true));
    EXPECT_EQ(call.dateMs, 1700000107000);
  }

  // ---- server rejected one of our messages ----
  server.deliver(
      {"ack", {{"class", "message"}, {"id", "OUT2"}, {"from", peerJid}, {"error", "479"}}, std::monostate{}});
  ASSERT_TRUE(events.waitFor([&] {
    for (const auto& u : events.updates)
      for (const auto& x : u.updates)
        if (x.key.id == "OUT2" && x.update.status() == proto::WebMessageInfo_Status_ERROR) return true;
    return false;
  }));

  sock.reset();
  std::filesystem::remove_all(folder);
}

// ---------------------------------------------------------------- M2d: sending

TEST(E2E, SendsMessagesToContactsAndGroupsAndResendsOnRetry) {
  FakeWaServer server(Scenario::Normal);
  const auto folder = tempDir("wa_e2e_send");
  {
    auth::MultiFileAuthState pairingAuth(folder);
    runPairing(server, pairingAuth);
  }
  const std::string me = FakeWaServer::kJid;  // 15551234567:12
  const std::string peerJid = "15550009999@s.whatsapp.net";
  const std::string group = "120363000000000000@g.us";
  BundlePeer peer;
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.usyncDevices["15551234567@s.whatsapp.net"] = {12};  // just us
    server.usyncDevices[peerJid] = {0};
    server.usyncLids[peerJid] = "88880009999@lid";  // sessions live under the LID
    server.keyBundles["88880009999@lid"] = peer.bundle();
    server.groups[group] = BinaryNode{
        "group",
        {{"id", "120363000000000000"}, {"subject", "G"}, {"addressing_mode", "pn"}, {"creation", "1690000000"}},
        std::vector<BinaryNode>{
            binary::node("participant", {{"jid", peerJid}}),
            binary::node("participant", {{"jid", "15551234567@s.whatsapp.net"}, {"type", "admin"}})}};
  }

  auth::MultiFileAuthState auth(folder);
  MessageEvents events;
  auto sock = socket::makeWASocket(noHistoryConfig(server), auth.state());
  sock->ev.on<socket::CredsUpdate>([&](const socket::CredsUpdate&) { auth.saveCreds(); });
  events.attach(*sock);
  sock->connect();
  ASSERT_TRUE(events.waitFor([&] { return events.open; }));

  auto sentMessage = [&](const std::string& id) {
    return server.waitForNode([&](const BinaryNode& n) { return n.tag == "message" && binary::attrOr(n, "id") == id; });
  };

  // ---- 1:1 text ----
  utils::AnyMessageContent text;
  text.text = "hi peer";
  const WAMessage sent = sock->sendMessage(peerJid, text);
  EXPECT_TRUE(sent.key.fromMe);
  EXPECT_EQ(sent.key.remoteJid, peerJid);
  auto stanza = sentMessage(sent.key.id);
  ASSERT_TRUE(stanza);
  EXPECT_EQ(binary::attrOr(*stanza, "to"), peerJid);
  EXPECT_EQ(binary::attrOr(*stanza, "type"), "text");
  EXPECT_TRUE(binary::getChild(*stanza, "device-identity"));  // first message: pkmsg
  // (a <reporting> token rides along only for some random paddings, as in Baileys)
  proto::Message got = peer.open(*stanza, peerJid, me);
  EXPECT_EQ(got.extendedtextmessage().text(), "hi peer");
  EXPECT_EQ(got.messagecontextinfo().messagesecret().size(), 32u);
  // our own copy is upserted (emitOwnEvents)
  ASSERT_TRUE(events.waitFor([&] { return events.upsertWithId(sent.key.id) != nullptr; }));
  {
    std::lock_guard<std::mutex> lk(events.m);
    EXPECT_EQ(events.upsertWithId(sent.key.id)->message().extendedtextmessage().text(), "hi peer");
  }

  // ---- delete for everyone (edit="7") ----
  utils::AnyMessageContent del;
  del.deleteKey = sent.key;
  const WAMessage revoke = sock->sendMessage(peerJid, del);
  stanza = sentMessage(revoke.key.id);
  ASSERT_TRUE(stanza);
  EXPECT_EQ(binary::attrOr(*stanza, "edit"), "7");
  got = peer.open(*stanza, peerJid, me);
  EXPECT_EQ(got.protocolmessage().type(), proto::Message_ProtocolMessage_Type_REVOKE);
  EXPECT_EQ(got.protocolmessage().key().id(), sent.key.id);

  // ---- poll ----
  utils::AnyMessageContent poll;
  poll.poll = utils::PollContent{"Lunch?", {"pizza", "sushi"}, 1};
  const WAMessage pollMsg = sock->sendMessage(peerJid, poll);
  stanza = sentMessage(pollMsg.key.id);
  ASSERT_TRUE(stanza);
  EXPECT_EQ(binary::attrOr(*stanza, "type"), "poll");
  const BinaryNode* meta = binary::getChild(*stanza, "meta");
  ASSERT_TRUE(meta);
  EXPECT_EQ(binary::attrOr(*meta, "polltype"), "creation");
  got = peer.open(*stanza, peerJid, me);
  EXPECT_EQ(got.pollcreationmessagev3().name(), "Lunch?");
  EXPECT_EQ(got.pollcreationmessagev3().options_size(), 2);

  // ---- LID-addressed chat (most chats today), echo of a received message ----
  // Our own LID lists our phone (0) and this device (12); me.lid came from
  // <success lid="123456789@lid"> without a device, and we must still skip 12.
  const std::string peerLid = "88880009999@lid";
  BundlePeer ownPhone;
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.usyncDevices[peerLid] = {0};
    server.usyncDevices["123456789@lid"] = {0, 12};
    server.keyBundles["123456789@lid"] = ownPhone.bundle();
  }
  WAMessage received;  // what an incoming message looks like after decryption
  received.key.remoteJid = peerLid;
  received.key.id = "IN-LID-1";
  received.mutableMessage()->set_conversation("Привет");
  received.mutableMessage()->mutable_senderkeydistributionmessage()->set_groupid("x");
  received.mutableMessage()->mutable_messagecontextinfo()->set_messagesecret(std::string(32, 'k'));
  const auto copy = utils::resendableContent(received);
  ASSERT_TRUE(copy);
  utils::AnyMessageContent echo;
  echo.raw = *copy;
  const WAMessage echoed = sock->sendMessage(peerLid, echo);
  stanza = sentMessage(echoed.key.id);
  ASSERT_TRUE(stanza);
  EXPECT_EQ(binary::attrOr(*stanza, "to"), peerLid);
  {
    std::vector<std::string> targets;
    for (const BinaryNode* to : binary::getChildren(*binary::getChild(*stanza, "participants"), "to"))
      targets.push_back(binary::attrOr(*to, "jid"));
    std::sort(targets.begin(), targets.end());
    EXPECT_EQ(targets, (std::vector<std::string>{"123456789@lid", peerLid}));  // not :12
  }
  got = peer.open(*stanza, peerLid, me);
  EXPECT_EQ(got.conversation(), "Привет");
  EXPECT_FALSE(got.has_senderkeydistributionmessage());
  EXPECT_EQ(got.messagecontextinfo().messagesecret().size(), 32u);
  EXPECT_NE(got.messagecontextinfo().messagesecret(), std::string(32, 'k'));
  // our phone gets the copy wrapped in a DeviceSentMessage
  const proto::Message dsm = ownPhone.open(*stanza, "123456789@lid", me);
  EXPECT_EQ(dsm.devicesentmessage().destinationjid(), peerLid);
  EXPECT_EQ(dsm.devicesentmessage().message().conversation(), "Привет");
  // non-content is never echoed
  WAMessage reaction;
  reaction.mutableMessage()->mutable_reactionmessage()->set_text("x");
  EXPECT_FALSE(utils::resendableContent(reaction));

  // ---- group: sender key to each device + skmsg ----
  utils::AnyMessageContent gtext;
  gtext.text = "hello group";
  const WAMessage gsent = sock->sendMessage(group, gtext);
  EXPECT_EQ(gsent.info.participant(), me);
  stanza = sentMessage(gsent.key.id);
  ASSERT_TRUE(stanza);
  EXPECT_EQ(binary::attrOr(*stanza, "to"), group);
  EXPECT_EQ(binary::attrOr(*stanza, "addressing_mode"), "pn");
  const BinaryNode* skmsg = nullptr;
  for (const BinaryNode& c : binary::getAllChildren(*stanza))
    if (c.tag == "enc" && binary::attrOr(c, "type") == "skmsg") skmsg = &c;
  ASSERT_TRUE(skmsg);
  const proto::Message skdm = peer.open(*stanza, peerJid, me);
  ASSERT_TRUE(skdm.has_senderkeydistributionmessage());
  EXPECT_EQ(skdm.senderkeydistributionmessage().groupid(), group);
  const std::string& axolotl = skdm.senderkeydistributionmessage().axolotlsenderkeydistributionmessage();
  peer.repo.processSenderKeyDistributionMessage(group, me, Bytes(axolotl.begin(), axolotl.end()));
  got = BundlePeer::decode(peer.repo.decryptGroupMessage(group, me, std::get<Bytes>(skmsg->content)));
  EXPECT_EQ(got.extendedtextmessage().text(), "hello group");

  // second group message: sender key already delivered -> skmsg only
  gtext.text = "again";
  const WAMessage gsent2 = sock->sendMessage(group, gtext);
  stanza = sentMessage(gsent2.key.id);
  ASSERT_TRUE(stanza);
  EXPECT_FALSE(binary::getChild(*stanza, "participants"));
  skmsg = binary::getChild(*stanza, "enc");
  ASSERT_TRUE(skmsg);
  got = BundlePeer::decode(peer.repo.decryptGroupMessage(group, me, std::get<Bytes>(skmsg->content)));
  EXPECT_EQ(got.extendedtextmessage().text(), "again");

  // ---- read receipts (privacy says nothing -> read-self) ----
  WAMessageKey incoming;
  incoming.remoteJid = peerJid;
  incoming.id = "IN1";
  sock->readMessages({incoming});
  auto rr =
      server.waitForNode([&](const BinaryNode& n) { return n.tag == "receipt" && binary::attrOr(n, "id") == "IN1"; });
  ASSERT_TRUE(rr);
  EXPECT_EQ(binary::attrOr(*rr, "type"), "read-self");
  EXPECT_EQ(binary::attrOr(*rr, "to"), peerJid);

  // ---- the peer failed to decrypt: retry receipt -> resend ----
  server.deliver({"receipt",
                  {{"from", peerJid}, {"id", sent.key.id}, {"type", "retry"}, {"t", "1700000200"}},
                  std::vector<BinaryNode>{
                      binary::node("retry", {{"count", "1"}, {"id", sent.key.id}, {"t", "1700000100"}, {"v", "1"}}),
                      binary::node("registration", {}, binary::encodeBigEndian(peer.creds.registrationId, 4))}});
  ASSERT_TRUE(server.waitForNode([&](const BinaryNode& n) { return isAckFor(n, "receipt", sent.key.id); }));
  // the resend reuses the message id: wait for the second stanza with it
  std::optional<BinaryNode> resent;
  {
    std::unique_lock<std::mutex> lk(server.mtx_);
    server.receivedCv.wait_for(lk, 10s, [&]() {
      int count = 0;
      for (const BinaryNode& n : server.received)
        if (n.tag == "message" && binary::attrOr(n, "id") == sent.key.id && ++count == 2) resent = n;
      return resent.has_value();
    });
  }
  ASSERT_TRUE(resent);
  got = peer.open(*resent, peerJid, me);
  EXPECT_EQ(got.extendedtextmessage().text(), "hi peer");

  sock.reset();
  std::filesystem::remove_all(folder);
}

// ---------------------------------------------------------------- M3: media

namespace {

int freeLocalPort() {
  wa::net::sock::startup();
  int fd = static_cast<int>(::socket(AF_INET, SOCK_STREAM, 0));
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t len = sizeof(a);
  if (::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 ||
      ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
    nettest::closeSock(fd);
    throw std::runtime_error("no free port");
  }
  nettest::closeSock(fd);
  return ntohs(a.sin_port);
}

// WhatsApp's media CDN in miniature: POST uploads (auth + token checked),
// GET downloads with Range support, 404 for "expired" paths.
class FakeMediaServer {
 public:
  FakeMediaServer() : port_(freeLocalPort()), server_(port_, "127.0.0.1") {
    server_.setOnConnectionCallback([this](ix::HttpRequestPtr req, std::shared_ptr<ix::ConnectionState>) {
      std::lock_guard<std::mutex> lk(mtx);
      return handle(*req);
    });
    auto res = server_.listen();
    if (!res.first) throw std::runtime_error("media listen failed: " + res.second);
    server_.start();
  }
  ~FakeMediaServer() { server_.stop(); }
  std::string host() const { return "127.0.0.1:" + std::to_string(port_); }

  std::mutex mtx;
  std::map<std::string, std::string> blobs;  // direct path -> stored bytes
  std::set<std::string> expired;
  std::set<std::string> forbidden;                   // 403, what the CDN answers for old media
  std::vector<std::string> uploadPaths;              // request paths of the uploads
  std::map<std::string, std::string> uploadHeaders;  // of the last upload
  std::vector<std::string> ranges;                   // Range headers of downloads
  std::map<std::string, std::string> redirects;      // path -> Location (301)
  std::map<std::string, std::string> contentTypes;   // path -> Content-Type for plain pages

 private:
  ix::HttpResponsePtr respond(int code, std::string body, ix::WebSocketHttpHeaders headers = {}) {
    return std::make_shared<ix::HttpResponse>(code, code == 200 || code == 206 ? "OK" : "Error", ix::HttpErrorCode::Ok,
                                              headers, std::move(body));
  }
  ix::HttpResponsePtr handle(const ix::HttpRequest& req) {
    if (req.method == "POST") {
      uploadPaths.push_back(req.uri);
      uploadHeaders.clear();
      for (const auto& [k, v] : req.headers) uploadHeaders[k] = v;
      if (req.uri.find("auth=MEDIA-AUTH") == std::string::npos) return respond(401, "{}");
      const std::string token = req.uri.substr(req.uri.rfind("token=") + 6);
      const std::string path = "/v/t62.7118-24/" + std::to_string(blobs.size()) + "_" + token;
      blobs[path] = req.body;
      std::string extra;  // business cover photos also get an fbid + token
      if (req.uri.rfind("/pps/biz-cover-photo", 0) == 0)
        extra = R"(,"meta_hmac":"HMAC1","fbid":987654321,"ts":1700000500)";
      return respond(200,
                     "{\"url\":\"http://" + host() + path + "?ccb=1\",\"direct_path\":\"" + path + "\"" + extra + "}");
    }
    const std::string path = req.uri.substr(0, req.uri.find('?'));
    if (auto r = redirects.find(path); r != redirects.end()) {
      ix::WebSocketHttpHeaders h;
      h["Location"] = r->second;
      return respond(301, "", h);
    }
    if (auto t = contentTypes.find(path); t != contentTypes.end() && blobs.count(path)) {
      ix::WebSocketHttpHeaders h;
      h["Content-Type"] = t->second;
      return respond(200, blobs[path], h);
    }
    if (forbidden.count(path)) return respond(403, "URL signature expired");
    if (expired.count(path) || !blobs.count(path)) return respond(404, "Not Found: expired media");
    const std::string& blob = blobs[path];
    auto it = req.headers.find("Range");
    if (it == req.headers.end()) return respond(200, blob);
    ranges.push_back(it->second);
    // bytes=a-[b] (b inclusive)
    const std::string spec = it->second.substr(6);
    const size_t dash = spec.find('-');
    const size_t from = std::stoull(spec.substr(0, dash));
    size_t to = blob.size();
    if (dash + 1 < spec.size()) to = std::min<size_t>(blob.size(), std::stoull(spec.substr(dash + 1)) + 1);
    return respond(206, blob.substr(from, to - from));
  }

  int port_;
  ix::HttpServer server_;
};

Bytes patterned(size_t n, uint8_t seed) {
  Bytes b(n);
  for (size_t i = 0; i < n; i++) b[i] = static_cast<uint8_t>((i * 31 + seed) ^ (i >> 7));
  return b;
}

}  // namespace

TEST(E2E, SendsDownloadsAndReuploadsMedia) {
  FakeWaServer server(Scenario::Normal);
  FakeMediaServer media;
  const auto folder = tempDir("wa_e2e_media");
  {
    auth::MultiFileAuthState pairingAuth(folder);
    runPairing(server, pairingAuth);
  }
  const std::string me = FakeWaServer::kJid;
  const std::string peerJid = "15550009999@s.whatsapp.net";
  BundlePeer peer;
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.usyncDevices["15551234567@s.whatsapp.net"] = {12};
    server.usyncDevices[peerJid] = {0};
    server.usyncLids[peerJid] = "88880009999@lid";
    server.keyBundles["88880009999@lid"] = peer.bundle();
    server.mediaHost = media.host();
  }
  auth::MultiFileAuthState auth(folder);
  MessageEvents events;
  auth::Config cfg = noHistoryConfig(server);
  cfg.mediaUrlScheme = "http";  // the fake CDN speaks plain HTTP
  auto sock = socket::makeWASocket(cfg, auth.state());
  sock->ev.on<socket::CredsUpdate>([&](const socket::CredsUpdate&) { auth.saveCreds(); });
  events.attach(*sock);
  sock->connect();
  ASSERT_TRUE(events.waitFor([&] { return events.open; }));
  auto sentMessage = [&](const std::string& id) {
    return server.waitForNode([&](const BinaryNode& n) { return n.tag == "message" && binary::attrOr(n, "id") == id; });
  };

  // ---- image from memory (larger than the 64 KiB download hold-back) ----
  const Bytes photo = patterned(150'000, 7);
  utils::AnyMessageContent imgContent;
  utils::MediaMessageInput img;
  img.media = utils::MediaInput::fromBytes(photo);
  img.caption = "look";
  img.width = 640;
  img.height = 480;
  imgContent.image = img;
  const WAMessage sentImg = sock->sendMessage(peerJid, imgContent);
  // our own upsert leaves the event buffer ~100 ms later; later updates to it
  // are separate events only after that (before, they merge into the upsert)
  ASSERT_TRUE(events.waitFor([&] { return events.upsertWithId(sentImg.key.id) != nullptr; }));
  auto stanza = sentMessage(sentImg.key.id);
  ASSERT_TRUE(stanza);
  EXPECT_EQ(binary::attrOr(*stanza, "type"), "media");
  {
    const BinaryNode* to = binary::getChild(*binary::getChild(*stanza, "participants"), "to");
    EXPECT_EQ(binary::attrOr(*binary::getChild(*to, "enc"), "mediatype"), "image");
  }
  const proto::Message got = peer.open(*stanza, peerJid, me);
  ASSERT_TRUE(got.has_imagemessage());
  const auto& im = got.imagemessage();
  EXPECT_EQ(im.caption(), "look");
  EXPECT_EQ(im.mimetype(), "image/jpeg");
  EXPECT_EQ(im.width(), 640u);
  EXPECT_EQ(im.filelength(), photo.size());
  EXPECT_EQ(im.url().rfind("http://" + media.host() + "/v/", 0), 0u);
  {
    std::lock_guard<std::mutex> lk(media.mtx);
    ASSERT_EQ(media.uploadPaths.size(), 1u);
    EXPECT_EQ(media.uploadPaths[0].rfind("/mms/image/", 0), 0u);
    const std::string& blob = media.blobs.at(im.directpath());
    EXPECT_EQ(crypto::sha256(Bytes(blob.begin(), blob.end())),
              Bytes(im.fileencsha256().begin(), im.fileencsha256().end()));
  }

  // the receiver downloads + decrypts it
  WAMessage incoming;
  incoming.key.remoteJid = peerJid;
  incoming.key.id = sentImg.key.id;
  incoming.key.fromMe = true;
  *incoming.mutableMessage() = got;
  EXPECT_EQ(sock->downloadMediaMessage(incoming), photo);

  // ranged download (e.g. seeking in a video)
  utils::MediaDownloadOptions range;
  range.scheme = "http";
  range.startByte = 70'000;
  range.endByte = 90'001;
  const auto content = utils::assertMediaContent(got);
  EXPECT_EQ(utils::downloadContentFromMessage(content.downloadable, "image", range),
            Bytes(photo.begin() + 70'000, photo.begin() + 90'001));
  {
    std::lock_guard<std::mutex> lk(media.mtx);
    ASSERT_FALSE(media.ranges.empty());
    EXPECT_EQ(media.ranges.back(), "bytes=69984-90016");
  }

  // ---- document from a file ----
  const auto docPath = folder / "report.pdf";
  const Bytes doc = patterned(3000, 9);
  {
    std::ofstream f(docPath, std::ios::binary);
    f.write(reinterpret_cast<const char*>(doc.data()), static_cast<std::streamsize>(doc.size()));
  }
  utils::AnyMessageContent docContent;
  utils::MediaMessageInput d;
  d.media = utils::MediaInput::fromFile(docPath.string());
  d.fileName = "report.pdf";
  docContent.document = d;
  const WAMessage sentDoc = sock->sendMessage(peerJid, docContent);
  stanza = sentMessage(sentDoc.key.id);
  ASSERT_TRUE(stanza);
  const proto::Message gotDoc = peer.open(*stanza, peerJid, me);
  EXPECT_EQ(gotDoc.documentmessage().filename(), "report.pdf");
  EXPECT_EQ(gotDoc.documentmessage().mimetype(), "application/pdf");
  WAMessage docMsg;
  docMsg.key = sentDoc.key;
  *docMsg.mutableMessage() = gotDoc;
  EXPECT_EQ(sock->downloadMediaMessage(docMsg), doc);
  {
    // Progress follows the network: bytes are reported as they arrive, before
    // the plaintext held back for the error-page check reaches the sink.
    std::string order;
    uint64_t received = 0;
    utils::MediaDownloadOptions o;
    o.onReceived = [&](uint64_t n) {
      received = n;
      order += 'r';
    };
    sock->downloadMediaMessage(docMsg, [&](const uint8_t*, size_t) { order += 's'; }, o);
    ASSERT_FALSE(order.empty());
    EXPECT_EQ(order.front(), 'r');
    EXPECT_GE(received, doc.size());
  }

  // ---- expired media: ask the phone to re-upload, then download ----
  const std::string oldPath = im.directpath();
  const std::string newPath = "/v/t62.7118-24/reuploaded";
  std::string retryPath = newPath;  // what the phone's re-upload answers
  const Bytes mediaKey(im.mediakey().begin(), im.mediakey().end());
  {
    std::lock_guard<std::mutex> lk(media.mtx);
    media.blobs[newPath] = media.blobs[oldPath];
    media.expired.insert(oldPath);
  }
  std::string reuploadTo = newPath;  // where the phone puts the file again (under server.mtx_)
  std::atomic<bool> phoneFails{false};
  std::atomic<int> retryRequests{0};
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.stanzaHook = [&](const BinaryNode& n) -> std::optional<BinaryNode> {
      if (n.tag != "receipt" || binary::attrOr(n, "type") != "server-error") return std::nullopt;
      ++retryRequests;
      const std::string id = binary::attrOr(n, "id");
      const BinaryNode* rmr = binary::getChild(n, "rmr");
      EXPECT_TRUE(rmr);
      EXPECT_EQ(binary::attrOr(*rmr, "jid"), peerJid);
      if (phoneFails)
        return BinaryNode{"notification",
                          {{"from", "@s.whatsapp.net"}, {"type", "mediaretry"}, {"id", id}, {"t", "1700000300"}},
                          std::vector<BinaryNode>{binary::node("rmr", {{"jid", peerJid}, {"from_me", "true"}}),
                                                  binary::node("error", {{"code", "2"}})}};  // NOT_FOUND
      proto::MediaRetryNotification r;
      r.set_stanzaid(id);
      r.set_directpath(reuploadTo);
      r.set_result(proto::MediaRetryNotification_ResultType_SUCCESS);
      const std::string plain = r.SerializeAsString();
      const Bytes iv = crypto::randomBytes(12);
      const Bytes ct = crypto::aesGcmEncrypt(Bytes(plain.begin(), plain.end()), utils::getMediaRetryKey(mediaKey), iv,
                                             Bytes(id.begin(), id.end()));
      return BinaryNode{"notification",
                        {{"from", "@s.whatsapp.net"}, {"type", "mediaretry"}, {"id", id}, {"t", "1700000300"}},
                        std::vector<BinaryNode>{binary::node("encrypt", {},
                                                             std::vector<BinaryNode>{binary::node("enc_p", {}, ct),
                                                                                     binary::node("enc_iv", {}, iv)}),
                                                binary::node("rmr", {{"jid", peerJid}, {"from_me", "true"}})}};
    };
  }
  EXPECT_EQ(sock->downloadMediaMessage(incoming), photo);  // 404 -> re-upload -> new path
  ASSERT_TRUE(server.waitForNode([&](const BinaryNode& n) { return isAckFor(n, "notification", sentImg.key.id); }));
  ASSERT_TRUE(events.waitFor([&] {
    for (const auto& u : events.updates)
      for (const auto& x : u.updates)
        if (x.key.id == sentImg.key.id && x.update.message().imagemessage().directpath() == newPath) return true;
    return false;
  }));
  EXPECT_EQ(retryRequests, 1);

  // ---- old media: the CDN answers 403 once the link's `oe` has passed ----
  auto withLink = [&](const std::string& path, int64_t expiry) {
    char oe[32];
    std::snprintf(oe, sizeof oe, "%llx", static_cast<unsigned long long>(expiry));
    const std::string directPath = path + "?ccb=11-4&oh=01_Q5Aa&oe=" + oe + "&_nc_sid=5e03e0";
    WAMessage m = incoming;
    m.mutableMessage()->mutable_imagemessage()->set_directpath(directPath);
    m.mutableMessage()->mutable_imagemessage()->set_url("http://" + media.host() + directPath);
    return m;
  };
  const std::string oldPath403 = "/v/t62.7118-24/old403";
  {
    std::lock_guard<std::mutex> lk(media.mtx);
    media.blobs[oldPath403] = media.blobs[oldPath];
    media.forbidden.insert(oldPath403);
    media.blobs["/v/t62.7118-24/reuploaded403"] = media.blobs[oldPath];
  }
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    reuploadTo = "/v/t62.7118-24/reuploaded403";
  }
  const int64_t now = utils::unixTimestampSeconds();
  EXPECT_EQ(sock->downloadMediaMessage(withLink(oldPath403, now - 86400)), photo);  // 403 + expired -> re-upload
  EXPECT_EQ(retryRequests, 2);
  // a 403 on a link that has not expired is not about the file being gone
  try {
    (void)sock->downloadMediaMessage(withLink(oldPath403, now + 86400));
    ADD_FAILURE() << "expected a 403";
  } catch (const WaError& e) {
    EXPECT_EQ(e.statusCode, 403);
  }
  EXPECT_EQ(retryRequests, 2);

  // ---- the phone no longer has it: the error carries its status ----
  phoneFails = true;
  try {
    (void)sock->downloadMediaMessage(incoming);  // 404 -> re-upload -> NOT_FOUND
    ADD_FAILURE() << "expected the phone's NOT_FOUND";
  } catch (const WaError& e) {
    EXPECT_EQ(e.statusCode, 404);
  }
  EXPECT_EQ(retryRequests, 3);
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.stanzaHook = nullptr;
  }

  sock.reset();
  std::filesystem::remove_all(folder);
}

// ---------------------------------------------------------------- M4: chats

namespace {

// The server's side of app-state sync: stored patches per collection, encoded
// / checked with the same sync key the client got via APP_STATE_SYNC_KEY_SHARE.
struct FakeAppState {
  std::string keyIdB64;
  proto::Message_AppStateSyncKeyData keyData;
  std::map<std::string, std::vector<std::string>> patches;  // collection -> serialized SyncdPatch (v1..vN)
  std::map<std::string, utils::LTHashState> states;
  std::vector<std::string> received;  // collections the client pushed patches to

  utils::AppStateKeyFetcher fetcher() const {
    return [this](const std::string& id) -> std::optional<proto::Message_AppStateSyncKeyData> {
      if (id != keyIdB64) return std::nullopt;
      return keyData;
    };
  }
  // A patch "another device" made.
  void add(const utils::WAPatchCreate& create) {
    auto enc = utils::encodeSyncdPatch(create, keyIdB64, states[create.type], fetcher());
    states[create.type] = enc.state;
    enc.patch.mutable_version()->set_version(uint64_t(enc.state.version));  // as the server stores it
    patches[create.type].push_back(enc.patch.SerializeAsString());
  }
  // w:sync:app:state: stores pushed patches, returns the ones after `version`.
  std::vector<BinaryNode> handle(const BinaryNode& iq) {
    std::vector<BinaryNode> out;
    const BinaryNode* sync = binary::getChild(iq, "sync");
    if (!sync) return out;
    for (const BinaryNode* c : binary::getChildren(*sync, "collection")) {
      const std::string name = binary::attrOr(*c, "name");
      const int64_t version = std::stoll(binary::attrOr(*c, "version", "0"));
      auto& list = patches[name];
      if (const BinaryNode* p = binary::getChild(*c, "patch")) {
        const Bytes& b = std::get<Bytes>(p->content);
        proto::SyncdPatch patch;
        EXPECT_TRUE(patch.ParseFromArray(b.data(), int(b.size())));
        EXPECT_EQ(version, int64_t(list.size())) << "patch not based on the latest version";
        patch.mutable_version()->set_version(list.size() + 1);
        // validate every MAC against our copy of the collection state
        states[name] = [&] {
          utils::LTHashState s = states[name];
          auto r = utils::decodeSyncdPatch(patch, name, s, fetcher(), nullptr, true);
          const auto keys = utils::mutationKeys(toBytes(keyData.keydata()));
          EXPECT_EQ(toBytes(patch.snapshotmac()),
                    utils::generateSnapshotMac(r.hash, int64_t(list.size() + 1), name, keys.snapshotMacKey));
          s.version = int64_t(list.size() + 1);
          s.hash = r.hash;
          s.indexValueMap = r.indexValueMap;
          return s;
        }();
        list.push_back(patch.SerializeAsString());
        received.push_back(name);
        continue;
      }
      std::vector<BinaryNode> ps;
      for (size_t v = size_t(version); v < list.size(); ++v)
        ps.push_back(binary::node("patch", {}, Bytes(list[v].begin(), list[v].end())));
      BinaryNode coll = binary::node("collection", {{"name", name}, {"version", std::to_string(list.size())}});
      if (!ps.empty()) coll.content = std::vector<BinaryNode>{binary::node("patches", {}, std::move(ps))};
      out.push_back(std::move(coll));
    }
    return {binary::node("sync", {}, std::move(out))};
  }
};

Bytes zlibCompress(const std::string& in) {
  uLongf n = compressBound(uLong(in.size()));
  Bytes out(n);
  EXPECT_EQ(compress(out.data(), &n, reinterpret_cast<const Bytef*>(in.data()), uLong(in.size())), Z_OK);
  out.resize(n);
  return out;
}

}  // namespace

TEST(E2E, SyncsAppStateHistoryPresenceAndSettings) {
  FakeWaServer server(Scenario::Normal);
  const auto folder = tempDir("wa_e2e_chats");
  {
    auth::MultiFileAuthState pairingAuth(folder);
    runPairing(server, pairingAuth);
  }
  const std::string peerJid = "15550009999@s.whatsapp.net";
  const std::string peerLid = "88880009999@lid";
  const std::string ownDevice = "123456789:3@lid";  // our phone

  FakeAppState appState;
  const Bytes keyId = crypto::randomBytes(6);
  appState.keyIdB64 = wa::base64Encode(keyId);
  appState.keyData.set_keydata(toStr(crypto::randomBytes(32)));
  appState.keyData.set_timestamp(1700000000);
  appState.keyData.mutable_fingerprint()->set_rawid(1);

  std::vector<BinaryNode> blocklistSets;
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.usyncDevices[peerJid] = {0};
    server.usyncLids[peerJid] = peerLid;
    server.iqHook = [&](const BinaryNode& n) -> std::optional<std::vector<BinaryNode>> {
      const std::string xmlns = binary::attrOr(n, "xmlns"), type = binary::attrOr(n, "type");
      if (xmlns == "w:sync:app:state") return appState.handle(n);
      if (xmlns == "blocklist" && type == "get")
        return std::vector<BinaryNode>{binary::node(
            "list", {}, std::vector<BinaryNode>{binary::node("item", {{"jid", "15550001111@s.whatsapp.net"}})})};
      if (xmlns == "blocklist" && type == "set") {
        blocklistSets.push_back(n);
        return std::vector<BinaryNode>{};
      }
      if (xmlns == "privacy" && type == "get")
        return std::vector<BinaryNode>{
            binary::node("privacy", {},
                         std::vector<BinaryNode>{binary::node("category", {{"name", "readreceipts"}, {"value", "all"}}),
                                                 binary::node("category", {{"name", "last"}, {"value", "contacts"}})})};
      if (xmlns == "w:profile:picture" && type == "get")
        return std::vector<BinaryNode>{binary::node("picture", {{"url", "https://pps.example/p.jpg"}, {"id", "1"}})};
      return std::nullopt;
    };
  }

  auth::MultiFileAuthState auth(folder);
  auto sock = socket::makeWASocket(testConfig(server), auth.state());
  sock->ev.on<socket::CredsUpdate>([&](const socket::CredsUpdate&) { auth.saveCreds(); });
  MessageEvents events;
  events.attach(*sock);
  std::vector<ChatsUpdate> chats;
  std::vector<ContactsUpsert> contacts;
  std::vector<MessagingHistorySet> history;
  std::vector<MessagingHistoryStatus> historyStatus;
  std::vector<PresenceUpdate> presences;
  sock->ev.on<ChatsUpdate>([&](const ChatsUpdate& e) { events.add(chats, e); });
  sock->ev.on<ContactsUpsert>([&](const ContactsUpsert& e) { events.add(contacts, e); });
  sock->ev.on<MessagingHistorySet>([&](const MessagingHistorySet& e) { events.add(history, e); });
  sock->ev.on<MessagingHistoryStatus>([&](const MessagingHistoryStatus& e) { events.add(historyStatus, e); });
  sock->ev.on<PresenceUpdate>([&](const PresenceUpdate& e) { events.add(presences, e); });
  sock->connect();
  ASSERT_TRUE(events.waitFor([&] { return events.open; }));

  // init queries on open: props, blocklist, privacy
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) { return binary::attrOr(n, "xmlns") == "abt"; }));
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) {
    return binary::attrOr(n, "xmlns") == "blocklist" && binary::attrOr(n, "type") == "get";
  }));
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) { return binary::attrOr(n, "xmlns") == "privacy"; }));

  std::optional<signal::PreKeyBundle> bundle;
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    bundle = server.clientBundle;
  }
  ASSERT_TRUE(bundle.has_value());
  Peer phone;
  phone.repo.injectE2ESession(FakeWaServer::kJid, *bundle);
  int msgNo = 0;
  auto fromPhone = [&](const proto::Message& m) {
    const std::string id = "SELF" + std::to_string(++msgNo);
    auto enc = phone.repo.encryptMessage(FakeWaServer::kJid, phone.encode(m));
    server.deliver({"message",
                    {{"from", ownDevice}, {"id", id}, {"t", "1700000100"}, {"type", "text"}, {"category", "peer"}},
                    std::vector<BinaryNode>{encNode(enc.type, enc.ciphertext)}});
    return id;
  };

  auto serverSync = [&](const std::string& collection, int version) {
    server.deliver(
        {"notification",
         {{"from", "s.whatsapp.net"}, {"type", "server_sync"}, {"id", "sync-" + collection}, {"t", "1700000200"}},
         std::vector<BinaryNode>{
             binary::node("collection", {{"name", collection}, {"version", std::to_string(version)}})}});
  };
  auto waitCreds = [&](auto pred) {
    for (int i = 0; i < 100; ++i) {
      if (pred(sock->creds())) return true;
      std::this_thread::sleep_for(50ms);
    }
    return false;
  };

  // ---- a collection synced before we have its key waits for the key ----
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    utils::ChatModification pushName;
    pushName.pushNameSetting = "Synced Name";
    appState.add(utils::chatModificationToAppPatch(pushName, ""));
  }
  serverSync("critical_block", 1);
  auto syncQueries = [&](const std::string& collection) {
    std::lock_guard<std::mutex> lk(server.mtx_);
    return std::count_if(server.received.begin(), server.received.end(), [&](const BinaryNode& n) {
      if (binary::attrOr(n, "xmlns") != "w:sync:app:state") return false;
      const BinaryNode* sync = binary::getChild(n, "sync");
      const BinaryNode* c = sync ? binary::getChild(*sync, "collection") : nullptr;
      return c && binary::attrOr(*c, "name") == collection;
    });
  };
  ASSERT_TRUE(
      server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "notification", "sync-critical_block"); }));
  EXPECT_EQ(syncQueries("critical_block"), 2);  // one retry (with a snapshot), then parked
  EXPECT_FALSE(sock->creds().me->name.has_value());

  // ---- the phone shares the app-state sync key ----
  proto::Message share;
  share.mutable_protocolmessage()->set_type(proto::Message_ProtocolMessage_Type_APP_STATE_SYNC_KEY_SHARE);
  auto* k = share.mutable_protocolmessage()->mutable_appstatesynckeyshare()->add_keys();
  k->mutable_keyid()->set_keyid(toStr(keyId));
  *k->mutable_keydata() = appState.keyData;
  fromPhone(share);
  ASSERT_TRUE(waitCreds([&](const auth::AuthCreds& c) { return c.myAppStateKeyId == appState.keyIdB64; }));
  // ... which re-syncs the parked collection
  ASSERT_TRUE(
      waitCreds([](const auth::AuthCreds& c) { return c.me->name == std::optional<std::string>("Synced Name"); }));
  EXPECT_EQ(syncQueries("critical_block"), 3);

  // ---- another device mutes a chat / edits a contact; server_sync ----
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    utils::ChatModification mute;
    mute.mute = 1800000000000;
    appState.add(utils::chatModificationToAppPatch(mute, peerJid));
    utils::ChatModification contact;
    proto::SyncActionValue_ContactAction ca;
    ca.set_fullname("Peer Person");
    ca.set_lidjid(peerLid);
    contact.contact = ca;
    appState.add(utils::chatModificationToAppPatch(contact, peerJid));
  }
  serverSync("regular_high", 1);
  serverSync("critical_unblock_low", 1);
  ASSERT_TRUE(events.waitFor([&] {
    for (const auto& u : chats)
      for (const auto& c : u.updates)
        if (c.id() == peerJid && c.muteendtime() == 1800000000000ull) return true;
    return false;
  })) << "mute not synced";
  ASSERT_TRUE(events.waitFor([&] {
    for (const auto& u : contacts)
      for (const auto& c : u.contacts)
        if (c.id == peerJid && c.name == std::optional<std::string>("Peer Person")) return true;
    return false;
  })) << "contact not synced";
  {
    auto v = auth.state().keys->getOne(auth::KeyType::AppStateSyncVersion, "regular_high");
    ASSERT_TRUE(v);
    std::lock_guard<std::mutex> lk(server.mtx_);
    const auto st = utils::LTHashState::fromJson(*v);
    EXPECT_EQ(st.version, 1);
    EXPECT_EQ(st.hash, appState.states["regular_high"].hash);  // same LTHash as the server's copy
  }

  // ---- we archive the chat: a patch based on v1, MACs valid, event emitted ----
  utils::ChatModification archive;
  archive.archive = true;
  utils::LastMessage last;
  last.key.remoteJid = peerJid;
  last.key.id = "LASTMSG";
  last.key.fromMe = false;
  last.messageTimestamp = 1700000100;
  archive.lastMessages.push_back(last);
  sock->chatModify(archive, peerJid);
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    ASSERT_EQ(appState.received, std::vector<std::string>{"regular_low"});
    ASSERT_EQ(appState.patches["regular_low"].size(), 1u);
    proto::SyncdPatch p;
    ASSERT_TRUE(p.ParseFromString(appState.patches["regular_low"][0]));
    bool sawArchive = false;
    (void)utils::decodeSyncdPatch(
        p, "regular_low", utils::LTHashState{}, appState.fetcher(),
        [&](const utils::ChatMutation& m) {
          EXPECT_EQ(m.index, (std::vector<std::string>{"archive", peerJid}));
          EXPECT_TRUE(m.syncAction.value().archivechataction().archived());
          sawArchive = true;
        },
        true);
    EXPECT_TRUE(sawArchive);
  }
  ASSERT_TRUE(events.waitFor([&] {
    for (const auto& u : chats)
      for (const auto& c : u.updates)
        if (c.id() == peerJid && c.archived()) return true;
    return false;
  })) << "own archive not emitted";
  {
    auto v = auth.state().keys->getOne(auth::KeyType::AppStateSyncVersion, "regular_low");
    ASSERT_TRUE(v);
    std::lock_guard<std::mutex> lk(server.mtx_);
    EXPECT_EQ(utils::LTHashState::fromJson(*v).version, 1);
    EXPECT_EQ(utils::LTHashState::fromJson(*v).hash, appState.states["regular_low"].hash);
  }

  // ---- history sync with an inline bootstrap payload ----
  proto::HistorySync hs;
  hs.set_synctype(proto::HistorySync_HistorySyncType_INITIAL_BOOTSTRAP);
  hs.set_progress(100);
  auto* conv = hs.add_conversations();
  conv->set_id(peerJid);
  conv->set_name("Peer Person");
  conv->set_unreadcount(2);
  auto* hm = conv->add_messages()->mutable_message();
  hm->mutable_key()->set_remotejid(peerJid);
  hm->mutable_key()->set_id("OLDMSG1");
  hm->mutable_key()->set_fromme(false);
  hm->set_messagetimestamp(1690000000);
  hm->mutable_message()->set_conversation("old message");
  auto* map = hs.add_phonenumbertolidmappings();
  map->set_pnjid("15550002222@s.whatsapp.net");
  map->set_lidjid("88880002222@lid");
  proto::Message histMsg;
  auto* hn = histMsg.mutable_protocolmessage();
  hn->set_type(proto::Message_ProtocolMessage_Type_HISTORY_SYNC_NOTIFICATION);
  hn->mutable_historysyncnotification()->set_synctype(proto::Message_HistorySyncType_INITIAL_BOOTSTRAP);
  hn->mutable_historysyncnotification()->set_progress(100);
  hn->mutable_historysyncnotification()->set_initialhistbootstrapinlinepayload(
      toStr(zlibCompress(hs.SerializeAsString())));
  fromPhone(histMsg);
  ASSERT_TRUE(events.waitFor([&] { return !history.empty(); })) << "no messaging-history.set";
  {
    std::lock_guard<std::mutex> lk(events.m);
    const auto& h = history.front();
    ASSERT_EQ(h.chats.size(), 1u);
    EXPECT_EQ(h.chats[0].id(), peerJid);
    EXPECT_EQ(h.chats[0].name(), "Peer Person");
    ASSERT_EQ(h.messages.size(), 1u);
    EXPECT_EQ(h.messages[0].key.id, "OLDMSG1");
    EXPECT_EQ(h.messages[0].message().conversation(), "old message");
    EXPECT_EQ(h.syncType, std::optional<int>(proto::HistorySync_HistorySyncType_INITIAL_BOOTSTRAP));
    EXPECT_EQ(h.isLatest, std::optional<bool>(true));
    EXPECT_TRUE(std::any_of(h.contacts.begin(), h.contacts.end(), [&](const Contact& c) {
      return c.id == peerJid && c.name == std::optional<std::string>("Peer Person");
    }));
    ASSERT_FALSE(historyStatus.empty());
    EXPECT_EQ(historyStatus.front().status, "complete");
  }
  EXPECT_EQ(sock->signalRepository().lidMapping().getLIDForPN("15550002222@s.whatsapp.net"),
            std::optional<std::string>("88880002222@lid"));
  ASSERT_TRUE(waitCreds(
      [](const auth::AuthCreds& c) { return c.processedHistoryMessagesJson.find("SELF") != std::string::npos; }));

  // ---- presence ----
  server.deliver({"presence", {{"from", peerJid}, {"type", "unavailable"}, {"last", "1700000500"}}, std::monostate{}});
  server.deliver(
      {"chatstate", {{"from", peerJid}}, std::vector<BinaryNode>{binary::node("composing", {{"media", "audio"}})}});
  ASSERT_TRUE(events.waitFor([&] { return presences.size() >= 2; }));
  {
    std::lock_guard<std::mutex> lk(events.m);
    const PresenceData& a = presences[0].presences.at(peerJid);
    EXPECT_EQ(a.lastKnownPresence, "unavailable");
    EXPECT_EQ(a.lastSeen, std::optional<int64_t>(1700000500));
    EXPECT_EQ(presences[1].presences.at(peerJid).lastKnownPresence, "recording");
  }
  sock->sendPresenceUpdate("composing", peerJid);
  auto chatstate = server.waitForNode([&](const BinaryNode& n) { return n.tag == "chatstate"; });
  ASSERT_TRUE(chatstate);
  EXPECT_EQ(binary::attrOr(*chatstate, "to"), peerJid);
  EXPECT_EQ(binary::attrOr(*chatstate, "from"), FakeWaServer::kJid);
  EXPECT_TRUE(binary::getChild(*chatstate, "composing"));
  sock->presenceSubscribe(peerJid);
  ASSERT_TRUE(server.waitForNode([&](const BinaryNode& n) {
    return n.tag == "presence" && binary::attrOr(n, "type") == "subscribe" && binary::attrOr(n, "to") == peerJid;
  }));

  // ---- privacy, blocklist, profile ----
  const auto privacy = sock->fetchPrivacySettings(true);
  EXPECT_EQ(privacy.at("readreceipts"), "all");
  EXPECT_EQ(privacy.at("last"), "contacts");
  EXPECT_EQ(sock->fetchBlocklist(), std::vector<std::string>{"15550001111@s.whatsapp.net"});
  sock->updateBlockStatus(peerJid, "block");
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    ASSERT_EQ(blocklistSets.size(), 1u);
    const BinaryNode* item = binary::getChild(blocklistSets[0], "item");
    ASSERT_TRUE(item);
    EXPECT_EQ(binary::attrOr(*item, "action"), "block");
    EXPECT_EQ(binary::attrOr(*item, "jid"), peerLid);
    EXPECT_EQ(binary::attrOr(*item, "pn_jid"), peerJid);
  }
  sock->updateReadReceiptsPrivacy("none");
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) {
    const BinaryNode* p = binary::getChild(n, "privacy");
    const BinaryNode* c = p ? binary::getChild(*p, "category") : nullptr;
    return c && binary::attrOr(*c, "name") == "readreceipts" && binary::attrOr(*c, "value") == "none";
  }));
  EXPECT_EQ(sock->profilePictureUrl(peerJid), std::optional<std::string>("https://pps.example/p.jpg"));
  sock->updateProfileStatus("busy");
  auto status = server.waitForNode([](const BinaryNode& n) { return binary::attrOr(n, "xmlns") == "status"; });
  ASSERT_TRUE(status);
  EXPECT_EQ(binary::getChildBuffer(*status, "status"), std::optional<Bytes>(toBytes("busy")));

  // ---- dirty bits: the second account_sync cleans the first timestamp ----
  auto dirty = [&](const std::string& ts) {
    server.deliver({"ib",
                    {{"from", "s.whatsapp.net"}},
                    std::vector<BinaryNode>{binary::node("dirty", {{"type", "account_sync"}, {"timestamp", ts}})}});
  };
  dirty("1700000600");
  ASSERT_TRUE(waitCreds([](const auth::AuthCreds& c) { return c.lastAccountSyncTimestamp == 1700000600; }));
  dirty("1700000700");
  auto clean =
      server.waitForNode([](const BinaryNode& n) { return binary::attrOr(n, "xmlns") == "urn:xmpp:whatsapp:dirty"; });
  ASSERT_TRUE(clean);
  EXPECT_EQ(binary::attrOr(*binary::getChild(*clean, "clean"), "timestamp"), "1700000600");

  sock.reset();
  std::filesystem::remove_all(folder);
}

// ---------------------------------------------------------------- M5: groups + communities

TEST(E2E, ManagesGroupsAndCommunities) {
  FakeWaServer server(Scenario::Normal);
  const auto folder = tempDir("wa_e2e_groups");
  {
    auth::MultiFileAuthState pairingAuth(folder);
    runPairing(server, pairingAuth);
  }
  const std::string group = "120363000000000001@g.us";
  const std::string community = "120363000000000100@g.us";
  const std::string subGroup = "120363000000000101@g.us";
  const std::string alice = "15550000001@s.whatsapp.net", bob = "15550000002@s.whatsapp.net";

  auto groupNode = [&](const std::string& id, std::vector<BinaryNode> extra = {}) {
    std::vector<BinaryNode> kids{
        binary::node("participant", {{"jid", "15551234567@s.whatsapp.net"}, {"type", "superadmin"}}),
        binary::node("participant", {{"jid", alice}})};
    for (auto& e : extra) kids.push_back(std::move(e));
    return BinaryNode{"group",
                      {{"id", id.substr(0, id.find('@'))},
                       {"subject", "Test group"},
                       {"s_t", "1700000000"},
                       {"creation", "1700000000"},
                       {"creator", "15551234567@s.whatsapp.net"},
                       {"addressing_mode", "pn"}},
                      std::move(kids)};
  };
  std::vector<BinaryNode> g2;  // every w:g2 request, in order
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.iqHook = [&](const BinaryNode& n) -> std::optional<std::vector<BinaryNode>> {
      if (binary::attrOr(n, "xmlns") != "w:g2") return std::nullopt;
      g2.push_back(n);
      const std::string to = binary::attrOr(n, "to"), type = binary::attrOr(n, "type");
      const auto& kids = binary::getAllChildren(n);
      const BinaryNode& req = kids.at(0);
      const std::string& tag = req.tag;
      if (tag == "create" && binary::getChild(req, "parent"))  // community
        return std::vector<BinaryNode>{binary::node("group", {{"id", community.substr(0, 18)}})};
      if (tag == "create") {
        if (binary::getChild(req, "linked_parent"))
          return std::vector<BinaryNode>{binary::node("group", {{"id", subGroup.substr(0, 18)}})};
        return std::vector<BinaryNode>{groupNode(group)};
      }
      if (tag == "query" && to == group)
        return std::vector<BinaryNode>{
            groupNode(group, {BinaryNode{"description",
                                         {{"id", "DESC1"}, {"participant", alice}, {"t", "1700000001"}},
                                         std::vector<BinaryNode>{binary::node("body", {}, toBytes("old desc"))}},
                              binary::node("ephemeral", {{"expiration", "86400"}}), binary::node("announcement"),
                              binary::node("member_add_mode", {}, toBytes("all_member_add"))})};
      if (tag == "query" && to == community)
        return std::vector<BinaryNode>{groupNode(community, {binary::node("parent")})};
      if (tag == "query" && to == subGroup)
        return std::vector<BinaryNode>{groupNode(subGroup, {binary::node("linked_parent", {{"jid", community}})})};
      if (tag == "add" || tag == "remove") {
        std::vector<BinaryNode> ps;
        for (const BinaryNode* p : binary::getChildren(req, "participant")) {
          BinaryNode r = binary::node("participant", {{"jid", binary::attrOr(*p, "jid")}});
          if (binary::attrOr(*p, "jid") == bob) r.attrs["error"] = "403";
          ps.push_back(r);
        }
        return std::vector<BinaryNode>{binary::node(tag, {}, std::move(ps))};
      }
      if (tag == "membership_approval_requests")
        return std::vector<BinaryNode>{
            binary::node("membership_approval_requests", {},
                         std::vector<BinaryNode>{binary::node(
                             "membership_approval_request",
                             {{"jid", bob}, {"request_method", "invite_link"}, {"request_time", "1700000002"}})})};
      if (tag == "membership_requests_action") {
        const BinaryNode& action = binary::getAllChildren(req).at(0);
        return std::vector<BinaryNode>{
            binary::node("membership_requests_action", {},
                         std::vector<BinaryNode>{binary::node(
                             action.tag, {}, std::vector<BinaryNode>{binary::node("participant", {{"jid", bob}})})})};
      }
      if (tag == "invite" && type == "get" && binary::attr(req, "code"))
        return std::vector<BinaryNode>{groupNode(group)};
      if (tag == "invite" && binary::attr(req, "code"))
        return std::vector<BinaryNode>{
            binary::node(to == "@g.us" && binary::attrOr(req, "code") == "COMM" ? "community" : "group",
                         {{"jid", binary::attrOr(req, "code") == "COMM" ? community : group}})};
      if (tag == "invite")
        return std::vector<BinaryNode>{binary::node("invite", {{"code", type == "get" ? "CODE1" : "CODE2"}})};
      if (tag == "participating" && binary::getChild(req, "participants")) {
        BinaryNode comm{"community",
                        {{"id", community.substr(0, 18)}, {"subject", "Comm"}, {"creation", "1700000000"}},
                        std::vector<BinaryNode>{binary::node("parent"),
                                                binary::node("participant", {{"jid", alice}, {"type", "admin"}})}};
        return std::vector<BinaryNode>{binary::node("groups", {}, std::vector<BinaryNode>{groupNode(group)}),
                                       binary::node("communities", {}, std::vector<BinaryNode>{comm})};
      }
      if (tag == "sub_groups")
        return std::vector<BinaryNode>{binary::node(
            "sub_groups", {},
            std::vector<BinaryNode>{binary::node(
                "group", {{"id", subGroup.substr(0, 18)}, {"subject", "Sub"}, {"creator", alice}, {"size", "3"}})})};
      if (tag == "accept") return std::vector<BinaryNode>{};
      return std::vector<BinaryNode>{};  // settings etc.
    };
  }

  auth::MultiFileAuthState auth(folder);
  auto sock = socket::makeWASocket(noHistoryConfig(server), auth.state());
  sock->ev.on<socket::CredsUpdate>([&](const socket::CredsUpdate&) { auth.saveCreds(); });
  MessageEvents events;
  events.attach(*sock);
  sock->connect();
  ASSERT_TRUE(events.waitFor([&] { return events.open; }));
  auto last = [&]() {
    std::lock_guard<std::mutex> lk(server.mtx_);
    return g2.back();
  };
  auto lastChild = [&]() { return binary::getAllChildren(last()).at(0); };

  // ---- create + metadata ----
  const GroupMetadata created = sock->groupCreate("Test group", {alice});
  EXPECT_EQ(created.id, group);
  EXPECT_EQ(created.subject, std::optional<std::string>("Test group"));
  ASSERT_EQ(created.participants.size(), 2u);
  EXPECT_EQ(created.participants[0].admin, std::optional<std::string>("superadmin"));
  {
    const BinaryNode c = lastChild();
    EXPECT_EQ(c.tag, "create");
    EXPECT_EQ(binary::attrOr(c, "subject"), "Test group");
    EXPECT_FALSE(binary::attrOr(c, "key").empty());
    EXPECT_EQ(binary::attrOr(*binary::getChild(c, "participant"), "jid"), alice);
    EXPECT_EQ(binary::attrOr(last(), "to"), "@g.us");
  }
  const GroupMetadata meta = sock->groupMetadata(group);
  EXPECT_EQ(meta.desc, std::optional<std::string>("old desc"));
  EXPECT_EQ(meta.descId, std::optional<std::string>("DESC1"));
  EXPECT_EQ(meta.ephemeralDuration, std::optional<int64_t>(86400));
  EXPECT_EQ(meta.announce, std::optional<bool>(true));
  EXPECT_EQ(meta.memberAddMode, std::optional<bool>(true));

  // ---- participants ----
  const auto added = sock->groupParticipantsUpdate(group, {alice, bob}, "add");
  ASSERT_EQ(added.size(), 2u);
  EXPECT_EQ(added[0].jid, alice);
  EXPECT_EQ(added[0].status, "200");
  EXPECT_EQ(added[1].status, "403");
  const auto requests = sock->groupRequestParticipantsList(group);
  ASSERT_EQ(requests.size(), 1u);
  EXPECT_EQ(requests[0].at("jid"), bob);
  EXPECT_EQ(requests[0].at("request_method"), "invite_link");
  const auto approved = sock->groupRequestParticipantsUpdate(group, {bob}, "approve");
  ASSERT_EQ(approved.size(), 1u);
  EXPECT_EQ(approved[0].jid, bob);
  EXPECT_EQ(approved[0].status, "200");
  EXPECT_TRUE(binary::getChild(lastChild(), "approve"));

  // ---- subject, description ----
  sock->groupUpdateSubject(group, "New subject");
  EXPECT_EQ(lastChild().tag, "subject");
  EXPECT_EQ(std::get<Bytes>(lastChild().content), toBytes("New subject"));
  sock->groupUpdateDescription(group, "new desc");
  {
    const BinaryNode d = lastChild();
    EXPECT_EQ(d.tag, "description");
    EXPECT_EQ(binary::attrOr(d, "prev"), "DESC1");
    EXPECT_FALSE(binary::attrOr(d, "id").empty());
    EXPECT_EQ(binary::getChildBuffer(d, "body"), std::optional<Bytes>(toBytes("new desc")));
  }
  sock->groupUpdateDescription(group, std::nullopt);
  EXPECT_EQ(binary::attrOr(lastChild(), "delete"), "true");
  EXPECT_FALSE(binary::attr(lastChild(), "id"));

  // ---- invites ----
  EXPECT_EQ(sock->groupInviteCode(group), std::optional<std::string>("CODE1"));
  EXPECT_EQ(sock->groupRevokeInvite(group), std::optional<std::string>("CODE2"));
  EXPECT_EQ(sock->groupAcceptInvite("ABC"), std::optional<std::string>(group));
  EXPECT_EQ(sock->groupGetInviteInfo("ABC").id, group);
  EXPECT_TRUE(sock->groupRevokeInviteV4(group, alice));
  EXPECT_EQ(lastChild().tag, "revoke");

  proto::Message_GroupInviteMessage invite;
  invite.set_groupjid(group);
  invite.set_invitecode("V4CODE");
  invite.set_inviteexpiration(1700100000);
  WAMessageKey inviteKey;
  inviteKey.remoteJid = alice;
  inviteKey.id = "INVITEMSG";
  sock->groupAcceptInviteV4(inviteKey, invite);
  {
    const BinaryNode a = lastChild();
    EXPECT_EQ(a.tag, "accept");
    EXPECT_EQ(binary::attrOr(a, "code"), "V4CODE");
    EXPECT_EQ(binary::attrOr(a, "expiration"), "1700100000");
    EXPECT_EQ(binary::attrOr(a, "admin"), alice);
    EXPECT_EQ(binary::attrOr(last(), "to"), group);
  }
  ASSERT_TRUE(events.waitFor([&] {
    bool expired = false, stub = false;
    for (const auto& u : events.updates)
      for (const auto& x : u.updates)
        if (x.key.id == "INVITEMSG" && x.update.message().groupinvitemessage().inviteexpiration() == 0) expired = true;
    for (const auto& u : events.upserts)
      for (const auto& m : u.messages)
        if (m.key.remoteJid == group &&
            m.info.messagestubtype() == proto::WebMessageInfo_StubType_GROUP_PARTICIPANT_ADD &&
            m.key.participant == alice &&
            m.firstStubParameter().find("\"id\":\"15551234567:12@s.whatsapp.net\"") != std::string::npos)
          stub = true;
    return expired && stub;
  }));

  // ---- settings ----
  sock->groupSettingUpdate(group, "locked");
  EXPECT_EQ(lastChild().tag, "locked");
  sock->groupMemberAddMode(group, "admin_add");
  EXPECT_EQ(lastChild().tag, "member_add_mode");
  {
    const BinaryNode m = lastChild();  // string content: a token or raw bytes on the wire
    const std::string text = std::holds_alternative<std::string>(m.content) ? std::get<std::string>(m.content)
                                                                            : toStr(std::get<Bytes>(m.content));
    EXPECT_EQ(text, "admin_add");
  }
  sock->groupJoinApprovalMode(group, "on");
  EXPECT_EQ(binary::attrOr(*binary::getChild(lastChild(), "group_join"), "state"), "on");
  sock->groupToggleEphemeral(group, 0);
  EXPECT_EQ(lastChild().tag, "not_ephemeral");
  sock->groupLeave(group);
  EXPECT_EQ(binary::attrOr(*binary::getChild(lastChild(), "group"), "id"), group);

  // ---- dirty bits: groups -> refetch everything, emit, clean ----
  server.deliver({"ib",
                  {{"from", "s.whatsapp.net"}},
                  std::vector<BinaryNode>{binary::node("dirty", {{"type", "groups"}, {"timestamp", "1700000800"}})}});
  ASSERT_TRUE(events.waitFor([&] {
    for (const auto& u : events.groups)
      for (const auto& g : u.updates)
        if (g.id == group && g.subject == std::optional<std::string>("Test group")) return true;
    return false;
  }));
  auto clean = server.waitForNode([](const BinaryNode& n) {
    const BinaryNode* c = binary::getChild(n, "clean");
    return binary::attrOr(n, "xmlns") == "urn:xmpp:whatsapp:dirty" && c && binary::attrOr(*c, "type") == "groups";
  });
  ASSERT_TRUE(clean);

  // ---- communities ----
  const auto comm = sock->communityCreate("Comm", "about");
  ASSERT_TRUE(comm);
  EXPECT_EQ(comm->id, community);
  EXPECT_EQ(comm->isCommunity, std::optional<bool>(true));
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    const BinaryNode& create = binary::getAllChildren(g2[g2.size() - 2]).at(0);  // before the metadata fetch
    EXPECT_EQ(create.tag, "create");
    const BinaryNode* desc = binary::getChild(create, "description");
    ASSERT_TRUE(desc);
    EXPECT_EQ(binary::attrOr(*desc, "id").size(), 12u);
    EXPECT_EQ(binary::getChildBuffer(*desc, "body"), std::optional<Bytes>(toBytes("about")));
    EXPECT_EQ(binary::attrOr(*binary::getChild(create, "parent"), "default_membership_approval_mode"),
              "request_required");
    EXPECT_TRUE(binary::getChild(create, "allow_non_admin_sub_group_creation"));
    EXPECT_TRUE(binary::getChild(create, "create_general_chat"));
  }
  const auto sub = sock->communityCreateGroup("Sub", {alice}, community);
  ASSERT_TRUE(sub);
  EXPECT_EQ(sub->id, subGroup);
  EXPECT_EQ(sub->linkedParent, std::optional<std::string>(community));

  const CommunityLinkedGroups linked = sock->communityFetchLinkedGroups(subGroup);
  EXPECT_EQ(linked.communityJid, community);
  EXPECT_FALSE(linked.isCommunity);
  ASSERT_EQ(linked.linkedGroups.size(), 1u);
  EXPECT_EQ(linked.linkedGroups[0].id, std::optional<std::string>(subGroup));
  EXPECT_EQ(linked.linkedGroups[0].owner, std::optional<std::string>(alice));
  EXPECT_EQ(linked.linkedGroups[0].size, std::optional<int64_t>(3));
  EXPECT_EQ(binary::attrOr(last(), "to"), community);

  sock->communityLinkGroup(group, community);
  {
    const BinaryNode l = lastChild();
    EXPECT_EQ(l.tag, "links");
    const BinaryNode* link = binary::getChild(l, "link");
    ASSERT_TRUE(link);
    EXPECT_EQ(binary::attrOr(*link, "link_type"), "sub_group");
    EXPECT_EQ(binary::attrOr(*binary::getChild(*link, "group"), "jid"), group);
  }
  sock->communityUnlinkGroup(group, community);
  EXPECT_EQ(binary::attrOr(lastChild(), "unlink_type"), "sub_group");
  const auto removed = sock->communityParticipantsUpdate(community, {alice}, "remove");
  ASSERT_EQ(removed.size(), 1u);
  EXPECT_EQ(binary::attrOr(lastChild(), "linked_groups"), "true");
  sock->communityJoinApprovalMode(community, "off");
  EXPECT_EQ(binary::attrOr(*binary::getChild(lastChild(), "community_join"), "state"), "off");
  EXPECT_EQ(sock->communityAcceptInvite("COMM"), std::optional<std::string>(community));
  sock->communityLeave(community);
  EXPECT_EQ(binary::attrOr(*binary::getChild(lastChild(), "community"), "id"), community);

  const auto all = sock->communityFetchAllParticipating();
  ASSERT_EQ(all.size(), 1u);
  const GroupMetadata& c = all.at(community);
  EXPECT_EQ(c.subject, std::optional<std::string>("Comm"));
  EXPECT_EQ(c.isCommunity, std::optional<bool>(true));
  ASSERT_EQ(c.participants.size(), 1u);
  EXPECT_EQ(c.participants[0].admin, std::optional<std::string>("admin"));

  sock.reset();
  std::filesystem::remove_all(folder);
}

// ---------------------------------------------------------------- M6: newsletters + mex

TEST(E2E, ManagesNewslettersOverMex) {
  FakeWaServer server(Scenario::Normal);
  const auto folder = tempDir("wa_e2e_newsletters");
  {
    auth::MultiFileAuthState pairingAuth(folder);
    runPairing(server, pairingAuth);
  }
  const std::string channel = "120363999999999999@newsletter";
  const std::string channelJson =
      R"({"id":")" + channel +
      R"(","state":{"type":"ACTIVE"},"thread_metadata":{"creation_time":"1700000000","description":{"id":"1","text":"about","update_time":"1"},)"
      R"("handle":null,"invite":"INVITE1","name":{"id":"2","text":"My channel","update_time":"1"},)"
      R"("picture":{"direct_path":"/v/pic","id":"77","type":"IMAGE"},"preview":{"direct_path":"/v/prev","id":"78","type":"PREVIEW"},)"
      R"("subscribers_count":"42","verification":"UNVERIFIED"},"viewer_metadata":{"mute":"OFF","role":"OWNER"}})";
  std::vector<std::pair<std::string, std::string>> mexCalls;  // {query_id, body}
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.iqHook = [&](const BinaryNode& n) -> std::optional<std::vector<BinaryNode>> {
      const std::string xmlns = binary::attrOr(n, "xmlns");
      if (xmlns == "newsletter") {
        if (binary::getChild(n, "live_updates"))
          return std::vector<BinaryNode>{binary::node("live_updates", {{"duration", "300"}})};
        return std::vector<BinaryNode>{
            binary::node("message_updates", {}, std::vector<BinaryNode>{binary::node("messages", {{"jid", channel}})})};
      }
      if (xmlns != "w:mex") return std::nullopt;
      const BinaryNode* q = binary::getChild(n, "query");
      const std::string id = binary::attrOr(*q, "query_id");
      const Bytes& body = std::get<Bytes>(q->content);
      mexCalls.emplace_back(id, toStr(body));
      std::string data;
      if (id == socket::mex::QueryIds::Create) data = R"({"data":{"xwa2_newsletter_create":)" + channelJson + "}}";
      else if (id == socket::mex::QueryIds::Metadata) data = R"({"data":{"xwa2_newsletter":)" + channelJson + "}}";
      else if (id == socket::mex::QueryIds::UpdateMetadata)
        data = R"({"data":{"xwa2_newsletter_update":{"id":")" + channel + R"("}}})";
      else if (id == socket::mex::QueryIds::AdminCount)
        data = R"({"data":{"xwa2_newsletter_admin":{"admin_count":3}}})";
      else if (id == socket::mex::QueryIds::Follow)
        data = R"({"data":{"xwa2_newsletter_join_v2":{"id":")" + channel + R"("}}})";
      else if (id == socket::mex::QueryIds::Mute)
        data = R"({"errors":[{"message":"Not allowed","extensions":{"error_code":403}}]})";
      else if (id == socket::mex::QueryIds::ReachoutTimelock)
        data =
            R"({"data":{"xwa2_fetch_account_reachout_timelock":{"is_active":true,"time_enforcement_ends":"1700003600","enforcement_type":"SPAM"}}})";
      else data = R"({"data":{}})";  // e.g. delete: no such path
      return std::vector<BinaryNode>{binary::node("result", {}, toBytes(data))};
    };
    // newsletter reactions are <message>s answered by an ack
    server.stanzaHook = [&](const BinaryNode& n) -> std::optional<BinaryNode> {
      if (n.tag != "message" || binary::attrOr(n, "type") != "reaction") return std::nullopt;
      return binary::node("ack",
                          {{"class", "message"}, {"id", binary::attrOr(n, "id")}, {"from", binary::attrOr(n, "to")}});
    };
  }

  auth::MultiFileAuthState auth(folder);
  auto sock = socket::makeWASocket(testConfig(server), auth.state());
  sock->ev.on<socket::CredsUpdate>([&](const socket::CredsUpdate&) { auth.saveCreds(); });
  MessageEvents events;
  events.attach(*sock);
  std::vector<socket::ConnectionUpdate::ReachoutTimelock> timelocks;
  sock->ev.on<socket::ConnectionUpdate>([&](const socket::ConnectionUpdate& u) {
    if (u.reachoutTimeLock) events.add(timelocks, *u.reachoutTimeLock);
  });
  sock->connect();
  ASSERT_TRUE(events.waitFor([&] { return events.open; }));
  auto lastMex = [&]() {
    std::lock_guard<std::mutex> lk(server.mtx_);
    return mexCalls.back();
  };

  // ---- create / metadata ----
  const NewsletterMetadata created = sock->newsletterCreate("My channel");
  EXPECT_EQ(lastMex().second, R"({"variables":{"input":{"name":"My channel","description":null}}})");
  EXPECT_EQ(created.id, channel);
  EXPECT_EQ(created.name, "My channel");
  EXPECT_EQ(created.description, std::optional<std::string>("about"));
  EXPECT_EQ(created.invite, std::optional<std::string>("INVITE1"));
  EXPECT_EQ(created.creationTime, std::optional<int64_t>(1700000000));
  EXPECT_EQ(created.subscribers, std::optional<int64_t>(42));
  ASSERT_TRUE(created.picture);
  EXPECT_EQ(created.picture->directPath, std::optional<std::string>("/v/pic"));
  EXPECT_EQ(created.picture->id, std::optional<std::string>("77"));
  EXPECT_EQ(created.muteState, std::optional<std::string>("OFF"));
  EXPECT_EQ(created.role, std::optional<std::string>("OWNER"));

  const auto meta = sock->newsletterMetadata("invite", "INVITE1");
  ASSERT_TRUE(meta);
  EXPECT_EQ(meta->id, channel);
  EXPECT_EQ(meta->json, channelJson);
  EXPECT_EQ(
      lastMex().second,
      R"({"variables":{"fetch_creation_time":true,"fetch_full_image":true,"fetch_viewer_metadata":true,"input":{"key":"INVITE1","type":"INVITE"}}})");

  // ---- updates ----
  EXPECT_EQ(sock->newsletterUpdateName(channel, "Renamed"), R"({"id":")" + channel + R"("})");
  EXPECT_EQ(lastMex().first, socket::mex::QueryIds::UpdateMetadata);
  EXPECT_EQ(lastMex().second,
            R"({"variables":{"newsletter_id":")" + channel + R"(","updates":{"name":"Renamed","settings":null}}})");
  {
    // an 8x4 24-bit BMP: turned into a 640x640 JPEG
    Bytes bmp(54 + 8 * 3 * 4, 0x40);
    const uint8_t hdr[] = {'B', 'M', 150, 0, 0, 0, 0, 0, 0, 0,  54, 0, 0, 0, 40, 0,  0, 0, 8,
                           0,   0,   0,   4, 0, 0, 0, 1, 0, 24, 0,  0, 0, 0, 0,  96, 0, 0, 0};
    std::copy(std::begin(hdr), std::end(hdr), bmp.begin());
    std::fill(bmp.begin() + sizeof(hdr), bmp.begin() + 54, 0);
    sock->newsletterUpdatePicture(channel, utils::MediaInput::fromBytes(bmp));
  }
  EXPECT_EQ(
      lastMex().second.rfind(R"({"variables":{"newsletter_id":")" + channel + R"(","updates":{"picture":"/9j/)", 0),
      0u);
  EXPECT_NE(lastMex().second.find(R"(","settings":null}}})"), std::string::npos);
  sock->newsletterRemovePicture(channel);
  EXPECT_NE(lastMex().second.find(R"("picture":"")"), std::string::npos);
  EXPECT_EQ(sock->newsletterAdminCount(channel), 3);
  EXPECT_EQ(sock->newsletterFollow(channel), R"({"id":")" + channel + R"("})");
  EXPECT_EQ(lastMex().second, R"({"variables":{"newsletter_id":")" + channel + R"("}})");

  // ---- errors: GraphQL error code, missing data path ----
  try {
    sock->newsletterMute(channel);
    ADD_FAILURE() << "mute should fail";
  } catch (const WaError& e) {
    EXPECT_EQ(e.statusCode, 403);
    EXPECT_EQ(std::string(e.what()), "GraphQL server error: Not allowed");
  }
  try {
    sock->newsletterDelete(channel);
    ADD_FAILURE() << "delete should fail";
  } catch (const WaError& e) {
    EXPECT_EQ(e.statusCode, 400);
    EXPECT_EQ(std::string(e.what()), "Failed to newsletter delete v2, unexpected response structure.");
  }

  // ---- reactions, messages, live updates ----
  sock->newsletterReactMessage(channel, "105", "👍");
  auto react = server.waitForNode(
      [](const BinaryNode& n) { return n.tag == "message" && binary::attrOr(n, "server_id") == "105"; });
  ASSERT_TRUE(react);
  EXPECT_EQ(binary::attrOr(*binary::getChild(*react, "reaction"), "code"), "👍");
  EXPECT_FALSE(binary::attr(*react, "edit"));
  sock->newsletterReactMessage(channel, "106");
  react = server.waitForNode(
      [](const BinaryNode& n) { return n.tag == "message" && binary::attrOr(n, "server_id") == "106"; });
  ASSERT_TRUE(react);
  EXPECT_EQ(binary::attrOr(*react, "edit"), "7");
  EXPECT_TRUE(binary::getChild(*react, "reaction")->attrs.empty());

  const BinaryNode fetched = sock->newsletterFetchMessages(channel, 10, 1700000000, 0);
  EXPECT_TRUE(binary::getChild(fetched, "message_updates"));
  auto fetchIq = server.waitForNode([](const BinaryNode& n) { return binary::attrOr(n, "xmlns") == "newsletter"; });
  ASSERT_TRUE(fetchIq);
  const BinaryNode* mu = binary::getChild(*fetchIq, "message_updates");
  ASSERT_TRUE(mu);
  EXPECT_EQ(binary::attrOr(*mu, "count"), "10");
  EXPECT_EQ(binary::attrOr(*mu, "since"), "1700000000");
  EXPECT_FALSE(binary::attr(*mu, "after"));
  EXPECT_EQ(sock->subscribeNewsletterUpdates(channel), std::optional<std::string>("300"));

  // ---- socket.ts mex calls ----
  const auto t = sock->fetchAccountReachoutTimelock();
  EXPECT_TRUE(t.isActive);
  EXPECT_EQ(t.timeEnforcementEndsMs, std::optional<int64_t>(1700003600000));
  EXPECT_EQ(t.enforcementType, "SPAM");
  ASSERT_TRUE(events.waitFor([&] { return !timelocks.empty(); }));

  sock.reset();
  std::filesystem::remove_all(folder);
}

// ---------------------------------------------------------------- M7: pairing code

TEST(PairingCode, MatchesBaileysVectors) {
  // produced by baileys@7.0.0-rc14 (bytesToCrockford, derivePairingCodeKey,
  // aesEncryptCTR, hkdf 'adv_secret')
  const std::vector<std::pair<std::string, std::string>> crockford = {
      {"Og==", "89"},           {"5JA=", "WK91"},         {"aLEP", "E3RHY"},        {"s2xG4Q==", "PEP5ER9"},
      {"tQZE35s=", "PM45AQWV"}, {"++l+QZs=", "ZGMQWHDV"}, {"oVW+s1M=", "M6BVXDTL"}, {"tojXxu7FYQ==", "PT5EGJQFRNHH"}};
  for (const auto& [in, out] : crockford) EXPECT_EQ(auth::bytesToCrockford(base64Decode(in)), out) << in;
  EXPECT_EQ(auth::derivePairingCodeKey("M6GS3S2J", base64Decode("5XibsY6H2t6zmPBSnYJfdP/zYrjl9YtdBNivhGbUZc0=")),
            base64Decode("reD87sEgUHPYV4chog2x+Bm87sIj0/YTrZCVAJulxT8="));
  EXPECT_EQ(auth::derivePairingCodeKey("YKZLRQKR", base64Decode("l3S4WaFxbckG+dT8t3UybSeS8JbDKHqPy8iq2CiUd30=")),
            base64Decode("h9ZPSadm3kgWCn7aRTwXKIcFBosrIynMOcxkcCIR2Wo="));
  EXPECT_EQ(crypto::aesCtr(base64Decode("5bH6BSrsh6g7h12toj9Lw384TPwHjJez+xgpdvCGdA8="),
                           base64Decode("rWdInYih0VWSrWmvr+UxZYneAH5T+If64ux/228BvcE="),
                           base64Decode("tHGpbMmy6Qd7WlszBPVKAQ==")),
            base64Decode("JJby+RBXrnRizWJm9MDlOKI16TBBRGZtkSs+GT7womQ="));
  EXPECT_EQ(crypto::aesCtr(base64Decode("g35VD6EEZc82rN+DdkbjMmfelHgepzWK76uxlj9PwzI="),
                           base64Decode("raHBXs4VnGNJHiRYNa+NWn5O4cl2WISIFCGjYgjTGxQ="),
                           base64Decode("8I7J47fscA1ljURDDMP2qg==")),
            base64Decode("87zLSkJwCi3J/GjI0o7sgvVM26Qcj+eGr2m105XG5wI="));
  const std::string info = "adv_secret";
  EXPECT_EQ(crypto::hkdf(
                base64Decode("DKyU+1Cp9JneXrzfFetR1TE5238yVnt9lW1lP0WzJC+"
                             "wp2kaDLmRAwcByem5K7dTY5EomqEI4pPsN06plDjBD8ZRXNPJxpgLUfCpc3WpGa2s56AvoEw7VNnrfSnv/cxo"),
                32, {}, Bytes(info.begin(), info.end())),
            base64Decode("qdXn2Zml2b8I2k3fmdm2fwLk1eykg5QnupxXU5FAliY="));
  // generated codes: 8 Crockford characters
  const std::string code = auth::bytesToCrockford(crypto::randomBytes(5));
  EXPECT_EQ(code.size(), 8u);
  EXPECT_EQ(code.find_first_not_of("123456789ABCDEFGHJKLMNPQRSTVWXYZ"), std::string::npos);
}

TEST(E2E, PairsWithPairingCode) {
  FakeWaServer server(Scenario::Normal);
  auth::AuthState state{auth::initAuthCreds(), std::make_shared<auth::MemoryKeyStore>()};
  const std::string code = "ABCD1234";
  const crypto::KeyPair phoneEph = crypto::generateKeyPair(), phoneIdentity = crypto::generateKeyPair();
  const Bytes ref = toBytes("LINK-REF");
  Bytes companionEphPub;
  std::optional<BinaryNode> finish;
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.stanzaHook = [&](const BinaryNode& n) -> std::optional<BinaryNode> {
      const BinaryNode* reg = n.tag == "iq" ? binary::getChild(n, "link_code_companion_reg") : nullptr;
      if (!reg) return std::nullopt;
      EXPECT_EQ(binary::attrOr(n, "xmlns"), "md");
      EXPECT_EQ(binary::attrOr(*reg, "jid"), "15551234567@s.whatsapp.net");
      if (binary::attrOr(*reg, "stage") == "companion_hello") {
        EXPECT_EQ(binary::attrOr(*reg, "should_show_push_notification"), "true");
        EXPECT_EQ(binary::getChildBuffer(*reg, "companion_server_auth_key_pub"),
                  std::optional<Bytes>(state.creds.noiseKey.pub));
        EXPECT_EQ(binary::getChildBuffer(*reg, "companion_platform_id"), std::optional<Bytes>(toBytes("1")));
        EXPECT_EQ(binary::getChildBuffer(*reg, "companion_platform_display"),
                  std::optional<Bytes>(toBytes("Chrome (Ubuntu)")));
        EXPECT_EQ(binary::getChildBuffer(*reg, "link_code_pairing_nonce"), std::optional<Bytes>(toBytes("0")));
        // the phone unwraps the companion's ephemeral key with the typed code
        const Bytes wrapped = *binary::getChildBuffer(*reg, "link_code_pairing_wrapped_companion_ephemeral_pub");
        EXPECT_EQ(wrapped.size(), 80u);
        const Bytes salt(wrapped.begin(), wrapped.begin() + 32), iv(wrapped.begin() + 32, wrapped.begin() + 48);
        companionEphPub =
            crypto::aesCtr(Bytes(wrapped.begin() + 48, wrapped.end()), auth::derivePairingCodeKey(code, salt), iv);
        // ... and answers with its own keys
        const Bytes pSalt = crypto::randomBytes(32), pIv = crypto::randomBytes(16);
        Bytes pWrapped = cat({pSalt, pIv, crypto::aesCtr(phoneEph.pub, auth::derivePairingCodeKey(code, pSalt), pIv)});
        return BinaryNode{
            "notification",
            {{"from", "s.whatsapp.net"}, {"type", "link_code_companion_reg"}, {"id", "lc-1"}, {"t", "1700000000"}},
            std::vector<BinaryNode>{
                BinaryNode{"link_code_companion_reg",
                           {},
                           std::vector<BinaryNode>{
                               binary::node("link_code_pairing_ref", {}, ref),
                               binary::node("primary_identity_pub", {}, phoneIdentity.pub),
                               binary::node("link_code_pairing_wrapped_primary_ephemeral_pub", {}, pWrapped)}}}};
      }
      finish = n;
      return std::nullopt;
    };
  }

  std::optional<std::string> requested;  // declared before the socket: outlives its worker
  std::mutex reqMtx;
  auto sock = socket::makeWASocket(testConfig(server), state);
  sock->ev.on<socket::ConnectionUpdate>([&](const socket::ConnectionUpdate& u) {
    std::lock_guard<std::mutex> lk(reqMtx);
    if (u.qr && !requested) requested = sock->requestPairingCode("15551234567", code);
  });
  sock->connect();
  ASSERT_TRUE(server.waitForNode(
      [](const BinaryNode& n) {
        const BinaryNode* reg = binary::getChild(n, "link_code_companion_reg");
        return reg && binary::attrOr(*reg, "stage") == "companion_finish";
      },
      wa::test::scaled(60s)));  // three PBKDF2 runs (2^17 rounds): ~1 s plain, ~20 s under ASan
  {
    std::lock_guard<std::mutex> lk(reqMtx);
    EXPECT_EQ(requested, std::optional<std::string>(code));
  }
  Bytes companionIdentityPub, advSecret;
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    ASSERT_TRUE(finish);
    const BinaryNode& reg = *binary::getChild(*finish, "link_code_companion_reg");
    EXPECT_EQ(binary::getChildBuffer(reg, "link_code_pairing_ref"), std::optional<Bytes>(ref));
    companionIdentityPub = *binary::getChildBuffer(reg, "companion_identity_public");
    EXPECT_EQ(companionIdentityPub, state.creds.signedIdentityKey.pub);
    // the phone opens the key bundle and derives the same ADV secret
    const Bytes bundle = *binary::getChildBuffer(reg, "link_code_pairing_wrapped_key_bundle");
    const Bytes salt(bundle.begin(), bundle.begin() + 32), iv(bundle.begin() + 32, bundle.begin() + 44);
    const Bytes companionShared = crypto::sharedKey(phoneEph.priv, companionEphPub);
    const std::string info = "link_code_pairing_key_bundle_encryption_key";
    const Bytes plain =
        crypto::aesGcmDecrypt(Bytes(bundle.begin() + 44, bundle.end()),
                              crypto::hkdf(companionShared, 32, salt, Bytes(info.begin(), info.end())), iv, {});
    ASSERT_EQ(plain.size(), 96u);
    EXPECT_EQ(Bytes(plain.begin(), plain.begin() + 32), companionIdentityPub);
    EXPECT_EQ(Bytes(plain.begin() + 32, plain.begin() + 64), phoneIdentity.pub);
    const Bytes random(plain.begin() + 64, plain.end());
    const std::string advInfo = "adv_secret";
    advSecret =
        crypto::hkdf(cat({companionShared, crypto::sharedKey(phoneIdentity.priv, companionIdentityPub), random}), 32,
                     {}, Bytes(advInfo.begin(), advInfo.end()));
  }
  auto c = sock->creds();
  for (int i = 0; i < 500 && !c.registered; ++i) {  // set once the finish iq is answered
    std::this_thread::sleep_for(20ms);
    c = sock->creds();
  }
  EXPECT_TRUE(c.registered);
  EXPECT_EQ(c.pairingCode, std::optional<std::string>(code));
  EXPECT_EQ(c.advSecretKey, base64Encode(advSecret));

  // the phone confirms; the usual pair-success (HMAC'd with the new ADV secret) follows
  server.pairWith(companionIdentityPub, advSecret);
  EXPECT_EQ(sock->waitForClose(), socket::NextAction::Reconnect);
  EXPECT_EQ(sock->lastDisconnectReason(), socket::kRestartRequired);
  c = sock->creds();
  ASSERT_TRUE(c.me);
  EXPECT_EQ(c.me->id, FakeWaServer::kJid);
  EXPECT_EQ(c.signalIdentities.size(), 1u);
  std::lock_guard<std::mutex> lk(server.mtx_);
  EXPECT_TRUE(server.deviceSignatureValid);
}

// ---------------------------------------------------------------- M7: business

TEST(E2E, ManagesBusinessCatalogAndProfile) {
  FakeWaServer server(Scenario::Normal);
  FakeMediaServer media;
  const auto folder = tempDir("wa_e2e_business");
  {
    auth::MultiFileAuthState pairingAuth(folder);
    runPairing(server, pairingAuth);
  }
  auto productNode = [](const std::string& id, const std::string& name, bool hidden) {
    return BinaryNode{
        "product",
        {{"is_hidden", hidden ? "true" : "false"}},
        std::vector<BinaryNode>{
            binary::node("id", {}, toBytes(id)), binary::node("name", {}, toBytes(name)),
            binary::node("description", {}, toBytes("desc " + name)), binary::node("price", {}, toBytes("15000")),
            binary::node("currency", {}, toBytes("USD")), binary::node("retailer_id", {}, toBytes("SKU-" + id)),
            binary::node("media", {},
                         std::vector<BinaryNode>{binary::node(
                             "image", {},
                             std::vector<BinaryNode>{
                                 binary::node("request_image_url", {}, toBytes("https://img/req/" + id)),
                                 binary::node("original_image_url", {}, toBytes("https://img/orig/" + id))})}),
            binary::node("status_info", {}, std::vector<BinaryNode>{binary::node("status", {}, toBytes("APPROVED"))})}};
  };
  std::vector<BinaryNode> biz;  // every business request
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.mediaHost = media.host();
    server.iqHook = [&](const BinaryNode& n) -> std::optional<std::vector<BinaryNode>> {
      const std::string xmlns = binary::attrOr(n, "xmlns");
      if (xmlns != "w:biz:catalog" && xmlns != "fb:thrift_iq" && xmlns != "w:biz") return std::nullopt;
      biz.push_back(n);
      const BinaryNode& req = binary::getAllChildren(n).at(0);
      if (req.tag == "product_catalog")
        return std::vector<BinaryNode>{binary::node(
            "product_catalog", {},
            std::vector<BinaryNode>{
                productNode("1", "Mug", false), productNode("2", "Hat", true),
                binary::node("paging", {}, std::vector<BinaryNode>{binary::node("after", {}, toBytes("CURSOR2"))})})};
      if (req.tag == "collections")
        return std::vector<BinaryNode>{binary::node(
            "collections", {},
            std::vector<BinaryNode>{binary::node(
                "collection", {},
                std::vector<BinaryNode>{
                    binary::node("id", {}, toBytes("C1")), binary::node("name", {}, toBytes("Summer")),
                    productNode("1", "Mug", false),
                    binary::node("status_info", {},
                                 std::vector<BinaryNode>{binary::node("status", {}, toBytes("APPROVED")),
                                                         binary::node("can_appeal", {}, toBytes("true"))})})})};
      if (req.tag == "order")
        return std::vector<BinaryNode>{binary::node(
            "order", {},
            std::vector<BinaryNode>{
                binary::node(
                    "product", {},
                    std::vector<BinaryNode>{
                        binary::node("id", {}, toBytes("1")), binary::node("name", {}, toBytes("Mug")),
                        binary::node("image", {},
                                     std::vector<BinaryNode>{binary::node("url", {}, toBytes("https://img/1"))}),
                        binary::node("price", {}, toBytes("15000")), binary::node("currency", {}, toBytes("USD")),
                        binary::node("quantity", {}, toBytes("2"))}),
                binary::node("price", {},
                             std::vector<BinaryNode>{binary::node("total", {}, toBytes("30000")),
                                                     binary::node("currency", {}, toBytes("USD"))})})};
      if (req.tag == "product_catalog_add" || req.tag == "product_catalog_edit")
        return std::vector<BinaryNode>{
            binary::node(req.tag, {}, std::vector<BinaryNode>{productNode("3", "Cap", false)})};
      if (req.tag == "product_catalog_delete")
        return std::vector<BinaryNode>{binary::node("product_catalog_delete", {{"deleted_count", "2"}})};
      return std::vector<BinaryNode>{};
    };
  }

  auth::MultiFileAuthState auth(folder);
  auth::Config cfg = testConfig(server);
  cfg.mediaUrlScheme = "http";
  auto sock = socket::makeWASocket(cfg, auth.state());
  sock->ev.on<socket::CredsUpdate>([&](const socket::CredsUpdate&) { auth.saveCreds(); });
  MessageEvents events;
  events.attach(*sock);
  sock->connect();
  ASSERT_TRUE(events.waitFor([&] { return events.open; }));
  auto lastChild = [&]() {
    std::lock_guard<std::mutex> lk(server.mtx_);
    return binary::getAllChildren(biz.back()).at(0);
  };

  // ---- catalog ----
  const utils::CatalogResult catalog = sock->getCatalog("", 5, "CURSOR1");
  ASSERT_EQ(catalog.products.size(), 2u);
  EXPECT_EQ(catalog.products[0].id, "1");
  EXPECT_EQ(catalog.products[0].name, "Mug");
  EXPECT_EQ(catalog.products[0].price, 15000);
  EXPECT_EQ(catalog.products[0].retailerId, std::optional<std::string>("SKU-1"));
  EXPECT_EQ(catalog.products[0].imageUrls.at("original"), "https://img/orig/1");
  EXPECT_EQ(catalog.products[0].reviewStatus.at("whatsapp"), "APPROVED");
  EXPECT_TRUE(catalog.products[1].isHidden);
  EXPECT_EQ(catalog.nextPageCursor, std::optional<std::string>("CURSOR2"));
  {
    const BinaryNode c = lastChild();
    EXPECT_EQ(binary::attrOr(c, "jid"), "15551234567@s.whatsapp.net");  // our own, normalized
    EXPECT_EQ(binary::attrOr(c, "allow_shop_source"), "true");
    EXPECT_EQ(binary::getChildBuffer(c, "limit"), std::optional<Bytes>(toBytes("5")));
    EXPECT_EQ(binary::getChildString(c, "after"), std::optional<std::string>("CURSOR1"));
  }
  const auto collections = sock->getCollections("15550000009@s.whatsapp.net");
  ASSERT_EQ(collections.size(), 1u);
  EXPECT_EQ(collections[0].name, "Summer");
  EXPECT_TRUE(collections[0].status.canAppeal);
  ASSERT_EQ(collections[0].products.size(), 1u);
  EXPECT_EQ(binary::attrOr(lastChild(), "biz_jid"), "15550000009@s.whatsapp.net");
  EXPECT_EQ(binary::getChildBuffer(lastChild(), "item_limit"), std::optional<Bytes>(toBytes("51")));

  const utils::OrderDetails order = sock->getOrderDetails("ORDER1", "VE9LRU4=");
  EXPECT_EQ(order.price.total, 30000);
  ASSERT_EQ(order.products.size(), 1u);
  EXPECT_EQ(order.products[0].quantity, 2);
  EXPECT_EQ(order.products[0].imageUrl, "https://img/1");
  EXPECT_EQ(binary::attrOr(lastChild(), "id"), "ORDER1");
  EXPECT_EQ(binary::getChildBuffer(lastChild(), "token"), std::optional<Bytes>(toBytes("VE9LRU4=")));

  // ---- products: one image uploaded, one already on WhatsApp ----
  utils::ProductCreate create;
  create.name = "Cap";
  create.description = "A cap";
  create.price = 9990;
  create.currency = "EUR";
  create.images = {utils::MediaInput::fromBytes(patterned(2000, 3)),
                   utils::MediaInput::fromUrl("https://mmg.whatsapp.net/o1/v/existing.jpg")};
  const utils::Product created = sock->productCreate(create);
  EXPECT_EQ(created.id, "3");
  {
    std::lock_guard<std::mutex> lk(media.mtx);
    ASSERT_EQ(media.uploadPaths.size(), 1u);
    EXPECT_EQ(media.uploadPaths[0].rfind("/product/image/", 0), 0u);
  }
  {
    const BinaryNode add = lastChild();
    EXPECT_EQ(add.tag, "product_catalog_add");
    const BinaryNode* p = binary::getChild(add, "product");
    ASSERT_TRUE(p);
    EXPECT_EQ(binary::attrOr(*p, "is_hidden"), "false");
    EXPECT_EQ(binary::attrOr(*p, "compliance_category"), "COUNTRY_ORIGIN_EXEMPT");
    EXPECT_FALSE(binary::getChild(*p, "id"));
    EXPECT_EQ(binary::getChildString(*p, "price"), std::optional<std::string>("9990"));
    const auto images = binary::getChildren(*binary::getChild(*p, "media"), "image");
    ASSERT_EQ(images.size(), 2u);
    EXPECT_EQ(
        binary::getChildString(*images[0], "url").value_or("").rfind("https://mmg.whatsapp.net/v/t62.7118-24/", 0), 0u);
    EXPECT_EQ(binary::getChildString(*images[1], "url"),
              std::optional<std::string>("https://mmg.whatsapp.net/o1/v/existing.jpg"));
    EXPECT_EQ(binary::getChildString(add, "width"), std::optional<std::string>("100"));
  }
  utils::ProductUpdate update;
  update.name = "Cap 2";
  update.description = "Better";
  update.price = 12000;
  update.currency = "EUR";
  sock->productUpdate("3", update);
  {
    const BinaryNode edit = lastChild();
    EXPECT_EQ(edit.tag, "product_catalog_edit");
    const BinaryNode* p = binary::getChild(edit, "product");
    EXPECT_EQ(binary::getChildString(*p, "id"), std::optional<std::string>("3"));
    EXPECT_FALSE(binary::attr(*p, "compliance_category"));
    EXPECT_FALSE(binary::attr(*p, "is_hidden"));
    EXPECT_FALSE(binary::getChild(*p, "media"));
  }
  EXPECT_EQ(sock->productDelete({"1", "2"}), 2);
  EXPECT_EQ(binary::getChildren(lastChild(), "product").size(), 2u);

  // ---- business profile ----
  utils::UpdateBusinessProfile profile;
  profile.address = "Main st. 1";
  profile.websites = std::vector<std::string>{"https://a.example", "https://b.example"};
  profile.hours = utils::UpdateBusinessProfile::Hours{
      "Europe/Berlin", {{"mon", "specific_hours", "540", "1080"}, {"sun", "open_24h", "", ""}}};
  sock->updateBusinessProfile(profile);
  {
    const BinaryNode bp = lastChild();
    EXPECT_EQ(bp.tag, "business_profile");
    EXPECT_EQ(binary::attrOr(bp, "v"), "3");
    EXPECT_EQ(binary::attrOr(bp, "mutation_type"), "delta");
    const auto& kids = binary::getAllChildren(bp);
    ASSERT_EQ(kids.size(), 4u);
    EXPECT_EQ(kids[0].tag, "address");
    EXPECT_EQ(kids[1].tag, "website");
    EXPECT_EQ(kids[2].tag, "website");
    EXPECT_EQ(binary::getChildString(bp, "address"), std::optional<std::string>("Main st. 1"));
    const auto days = binary::getChildren(kids[3], "business_hours_config");
    ASSERT_EQ(days.size(), 2u);
    EXPECT_EQ(binary::attrOr(*days[0], "open_time"), "540");
    EXPECT_FALSE(binary::attr(*days[1], "open_time"));
    EXPECT_EQ(binary::attrOr(kids[3], "timezone"), "Europe/Berlin");
  }
  EXPECT_EQ(sock->updateCoverPhoto(utils::MediaInput::fromBytes(patterned(1000, 5))), "987654321");
  {
    const BinaryNode bp = lastChild();
    const BinaryNode* cover = binary::getChild(bp, "cover_photo");
    ASSERT_TRUE(cover);
    EXPECT_EQ(binary::attrOr(*cover, "op"), "update");
    EXPECT_EQ(binary::attrOr(*cover, "token"), "HMAC1");
    EXPECT_EQ(binary::attrOr(*cover, "ts"), "1700000500");
    std::lock_guard<std::mutex> lk(media.mtx);
    EXPECT_EQ(media.uploadPaths.back().rfind("/pps/biz-cover-photo/", 0), 0u);
  }
  sock->removeCoverPhoto("987654321");
  EXPECT_EQ(binary::attrOr(*binary::getChild(lastChild(), "cover_photo"), "op"), "delete");

  sock.reset();
  std::filesystem::remove_all(folder);
}

// ---------------------------------------------------------------- socket.ts odds and ends

TEST(E2E, SocketUtilities) {
  FakeWaServer server(Scenario::Normal);
  const auto folder = tempDir("wa_e2e_socket_utils");
  {
    auth::MultiFileAuthState pairingAuth(folder);
    runPairing(server, pairingAuth);
  }
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.stanzaHook = [](const BinaryNode& n) -> std::optional<BinaryNode> {  // w:stats iqs carry no type
      if (binary::attrOr(n, "xmlns") != "w:stats") return std::nullopt;
      return binary::node("iq", {{"from", "s.whatsapp.net"}, {"type", "result"}, {"id", binary::attrOr(n, "id")}});
    };
  }
  auth::MultiFileAuthState auth(folder);
  auto sock = socket::makeWASocket(testConfig(server), auth.state());
  std::mutex m;
  std::vector<std::string> order;  // end handler vs close event
  sock->registerSocketEndHandler([&](int code, const std::string&) {
    std::lock_guard<std::mutex> lk(m);
    order.push_back("end:" + std::to_string(code));
  });
  sock->ev.on<socket::ConnectionUpdate>([&](const socket::ConnectionUpdate& u) {
    std::lock_guard<std::mutex> lk(m);
    if (u.connection == "close") order.push_back("close");
  });
  sock->connect();
  const auto open = sock->waitForConnectionUpdate(
      [](const socket::ConnectionUpdate& u) { return u.connection == "open"; }, std::chrono::seconds(10));
  EXPECT_EQ(open.connection, std::optional<std::string>("open"));
  sock->waitForSocketOpen();

  // connectTimings(): every step of this connect was reached, and the first attempt stood
  const socket::WASocket::ConnectTimings times = sock->connectTimings();
  EXPECT_GE(times.dnsMs, 0);
  EXPECT_GE(times.tcpMs, 0);
  EXPECT_GE(times.upgradeMs, 0);
  EXPECT_GE(times.noiseMs, 0);
  EXPECT_GE(times.loginMs, 0);
  EXPECT_GE(times.totalMs, times.loginMs);
  EXPECT_EQ(times.attempts, 1);

  // sendQuery()/awaitQuery(): both queries are out before either is awaited, the replies are
  // taken in any order, and one never answered times out counting from its send.
  auto iq = [](const char* xmlns, bool typed) {
    BinaryNode n = binary::node("iq", {{"to", "s.whatsapp.net"}, {"xmlns", xmlns}});
    if (typed) n.attrs["type"] = "get";  // the fake server answers typed iqs it does not know with a result
    return n;
  };
  socket::WASocket::PendingQuery qa = sock->sendQuery(iq("test:a", true));
  socket::WASocket::PendingQuery qb = sock->sendQuery(iq("test:b", true));
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) { return binary::attrOr(n, "xmlns") == "test:b"; }));
  const BinaryNode rb = sock->awaitQuery(qb);
  const BinaryNode ra = sock->awaitQuery(qa);
  EXPECT_EQ(binary::attrOr(ra, "type"), "result");
  EXPECT_NE(binary::attrOr(ra, "id"), binary::attrOr(rb, "id"));
  EXPECT_THROW((void)sock->awaitQuery(qa), WaError);  // already taken
  socket::WASocket::PendingQuery silent = sock->sendQuery(iq("test:silent", false), std::chrono::milliseconds(200));
  try {
    (void)sock->awaitQuery(silent);
    ADD_FAILURE() << "an unanswered query returned";
  } catch (const WaError& e) {
    EXPECT_EQ(e.statusCode, socket::kTimedOut);
  }
  // never awaited, and destroyed after the socket (sock.reset() below): must not touch it (ASan)
  socket::WASocket::PendingQuery dropped = sock->sendQuery(iq("test:dropped", false));

  wam::BinaryInfo info;
  info.events.push_back({"WamDroppedEvent", {{"droppedEventCode", int64_t(1)}}, {}});
  const Bytes wamBuf = wam::encodeWAM(info);
  sock->sendWAMBuffer(wamBuf);
  auto stats = server.waitForNode([](const BinaryNode& n) { return binary::attrOr(n, "xmlns") == "w:stats"; });
  ASSERT_TRUE(stats);
  const BinaryNode* add = binary::getChild(*stats, "add");
  ASSERT_TRUE(add);
  EXPECT_EQ(std::get<Bytes>(add->content), wamBuf);
  EXPECT_FALSE(binary::attrOr(*add, "t").empty());

  sock->sendRawMessage(binary::encodeBinaryNode(binary::node("presence", {{"type", "raw-test"}})));
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) { return binary::attrOr(n, "type") == "raw-test"; }));

  // an update that never comes times out
  EXPECT_THROW(sock->waitForConnectionUpdate([](const socket::ConnectionUpdate& u) { return u.qr.has_value(); },
                                             std::chrono::milliseconds(200)),
               WaError);
  sock->end(socket::kConnectionClosed, "bye");
  sock->waitForClose();
  {
    std::lock_guard<std::mutex> lk(m);
    EXPECT_EQ(order, (std::vector<std::string>{"end:428", "close"}));
  }
  EXPECT_THROW(sock->waitForSocketOpen(std::chrono::milliseconds(100)), WaError);
  sock.reset();
  std::filesystem::remove_all(folder);
}

// ---------------------------------------------------------------- link previews

TEST(E2E, BuildsLinkPreviews) {
  FakeMediaServer web;
  // a 64x32 BMP as the page's og:image
  Bytes bmp(54 + 64 * 32 * 3, 0x80);
  const uint8_t hdr[] = {'B', 'M', 0, 0,  0, 0, 0, 0, 0, 0,  54, 0, 0, 0, 40, 0, 0, 0, 64,
                         0,   0,   0, 32, 0, 0, 0, 1, 0, 24, 0,  0, 0, 0, 0,  0, 0, 0, 0};
  std::copy(std::begin(hdr), std::end(hdr), bmp.begin());
  std::fill(bmp.begin() + sizeof(hdr), bmp.begin() + 54, 0);
  {
    std::lock_guard<std::mutex> lk(web.mtx);
    web.blobs["/img/pic.bmp"] = toStr(bmp);
    web.contentTypes["/img/pic.bmp"] = "image/bmp";
    web.blobs["/article"] =
        R"(<html><head><meta property="og:title" content="Big &amp; news">)"
        R"(<meta name="description" content="Short summary"><meta property="og:image" content="img/pic.bmp"></head></html>)";
    web.contentTypes["/article"] = "text/html; charset=utf-8";
    web.redirects["/short"] = "/article";
  }
  utils::UrlInfoOptions opts;
  opts.allowPrivateHosts = true;  // the fake site is on 127.0.0.1
  const std::string link = "http://" + web.host() + "/short";
  const auto info = utils::getUrlInfo(link, opts);
  ASSERT_TRUE(info);
  EXPECT_EQ(info->title, "Big & news");
  EXPECT_EQ(info->description, "Short summary");
  EXPECT_EQ(info->matchedText, link);
  EXPECT_EQ(info->canonicalUrl, "http://" + web.host() + "/article");  // after the redirect
  EXPECT_EQ(info->originalThumbnailUrl, "http://" + web.host() + "/img/pic.bmp");
  ASSERT_TRUE(info->jpegThumbnail);
  const utils::ImageThumb thumb = utils::extractImageThumb(*info->jpegThumbnail);
  EXPECT_EQ(thumb.width, 192);
  EXPECT_EQ(thumb.height, 96);
  EXPECT_FALSE(utils::getUrlInfo("http://" + web.host() + "/img/pic.bmp", opts));  // not a page
  EXPECT_FALSE(utils::getUrlInfo(link));                                           // private host refused by default

  // high-quality thumbnail: the image is uploaded (thumbnail-link keys)
  opts.uploadImage = [&](const Bytes& data, const utils::MediaType& type, const std::string& sha) {
    EXPECT_EQ(type, "image");
    utils::MediaUploadResult r;
    r.directPath = "/v/t62/hq_" + sha.substr(0, 4);
    r.mediaUrl = "https://mmg.whatsapp.net" + r.directPath;
    (void)data;
    return r;
  };
  const auto hq = utils::getUrlInfo(link, opts);
  ASSERT_TRUE(hq && hq->highQualityThumbnail);
  EXPECT_EQ(hq->highQualityThumbnail->width(), 64u);
  EXPECT_EQ(hq->highQualityThumbnail->height(), 32u);
  EXPECT_TRUE(hq->jpegThumbnail);

  // a text message picks the preview up through getUrlInfo
  utils::AnyMessageContent text;
  text.text = "read https://news.example/a now";
  utils::MessageGenerationOptions gen;
  std::string asked;
  gen.getUrlInfo = [&](const std::string& url) {
    asked = url;
    return hq;
  };
  const proto::Message m = utils::generateWAMessageContent(text, gen);
  EXPECT_EQ(asked, "https://news.example/a");
  const auto& ext = m.extendedtextmessage();
  EXPECT_EQ(ext.title(), "Big & news");
  EXPECT_EQ(ext.thumbnaildirectpath(), hq->highQualityThumbnail->directpath());
  EXPECT_EQ(ext.thumbnailwidth(), 64u);
  EXPECT_EQ(ext.mediakey(), hq->highQualityThumbnail->mediakey());
  text.noLinkPreview = true;
  asked.clear();
  EXPECT_FALSE(utils::generateWAMessageContent(text, gen).extendedtextmessage().has_title());
  EXPECT_TRUE(asked.empty());
}

TEST(E2E, MediaCacheUploadsUrlMediaOnce) {
  FakeMediaServer web;
  Bytes bmp(54 + 16 * 16 * 3, 0x30);
  const uint8_t hdr[] = {'B', 'M', 0, 0,  0, 0, 0, 0, 0, 0,  54, 0, 0, 0, 40, 0, 0, 0, 16,
                         0,   0,   0, 16, 0, 0, 0, 1, 0, 24, 0,  0, 0, 0, 0,  0, 0, 0, 0};
  std::copy(std::begin(hdr), std::end(hdr), bmp.begin());
  std::fill(bmp.begin() + sizeof(hdr), bmp.begin() + 54, 0);
  {
    std::lock_guard<std::mutex> lk(web.mtx);
    web.blobs["/cat.bmp"] = toStr(bmp);
  }
  int uploads = 0;
  utils::MessageGenerationOptions opts;
  opts.mediaCache = utils::makeMemoryMediaCache();
  opts.upload = [&](const Bytes&, const utils::MediaType&, const std::string&) {
    ++uploads;
    utils::MediaUploadResult r;
    r.directPath = "/v/t62/cat" + std::to_string(uploads);
    r.mediaUrl = "https://mmg.whatsapp.net" + r.directPath;
    return r;
  };
  utils::MediaMessageInput img;
  img.media = utils::MediaInput::fromUrl("http://" + web.host() + "/cat.bmp");
  img.caption = "first";
  const proto::Message a = utils::prepareWAMessageMedia(img, "image", opts);
  img.caption = "second";
  const proto::Message b = utils::prepareWAMessageMedia(img, "image", opts);
  EXPECT_EQ(uploads, 1);
  EXPECT_EQ(a.imagemessage().directpath(), b.imagemessage().directpath());
  EXPECT_EQ(a.imagemessage().mediakey(), b.imagemessage().mediakey());
  EXPECT_EQ(b.imagemessage().caption(), "second");
  EXPECT_EQ(b.imagemessage().width(), 16u);
  utils::MediaMessageInput local;
  local.media = utils::MediaInput::fromBytes(bmp);  // not from a URL: not cached
  (void)utils::prepareWAMessageMedia(local, "image", opts);
  (void)utils::prepareWAMessageMedia(local, "image", opts);
  EXPECT_EQ(uploads, 3);
  // A local file with the caller's cacheKey is: sent again after a dropped connection, it is not
  // uploaded again; a changed file (another key) is.
  local.cacheKey = "file:/photos/a.bmp|1024|1000";
  const proto::Message c1 = utils::prepareWAMessageMedia(local, "image", opts);
  const proto::Message c2 = utils::prepareWAMessageMedia(local, "image", opts);
  EXPECT_EQ(uploads, 4);
  EXPECT_EQ(c1.imagemessage().mediakey(), c2.imagemessage().mediakey());
  local.cacheKey = "file:/photos/a.bmp|1024|2000";
  (void)utils::prepareWAMessageMedia(local, "image", opts);
  EXPECT_EQ(uploads, 5);
  // A URL can never name a cacheKey's entry: a bot sending URLs its users give it must not hand
  // one of them a local file uploaded for someone else (the URL is fetched, and fails here).
  utils::MediaMessageInput spoof;
  spoof.media = utils::MediaInput::fromUrl("key:" + local.cacheKey);
  EXPECT_ANY_THROW((void)utils::prepareWAMessageMedia(spoof, "image", opts));
  spoof.media = utils::MediaInput::fromUrl("/key:" + local.cacheKey);
  EXPECT_ANY_THROW((void)utils::prepareWAMessageMedia(spoof, "image", opts));
  EXPECT_EQ(uploads, 5);
}

// Config::agent (WebSocket proxy), fetchAgent (HTTP proxy) and
// options.headers: login through a SOCKS5 proxy, media up- and download
// through an HTTP CONNECT proxy, both with credentials.
TEST(E2E, ConnectsAndTransfersMediaThroughProxies) {
  FakeWaServer server(Scenario::Normal);
  FakeMediaServer media;
  nettest::Proxy wsProxy(nettest::Proxy::Kind::Socks5, "wa", "pw");
  nettest::Proxy httpProxy(nettest::Proxy::Kind::HttpConnect, "media", "pw2");
  const auto folder = tempDir("wa_e2e_proxy");
  {
    auth::MultiFileAuthState pairingAuth(folder);
    runPairing(server, pairingAuth);
  }
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.mediaHost = media.host();
  }
  auth::MultiFileAuthState auth(folder);
  auth::Config cfg = noHistoryConfig(server);
  cfg.agent = wsProxy.url();
  cfg.fetchAgent = httpProxy.url();
  cfg.options.headers["X-Client"] = "baileys-cpp-test";
  cfg.mediaUrlScheme = "http";
  auto sock = socket::makeWASocket(cfg, auth.state());
  Updates up;
  sock->ev.on<socket::CredsUpdate>([&](const socket::CredsUpdate&) { auth.saveCreds(); });
  sock->ev.on<socket::ConnectionUpdate>(std::ref(up));
  sock->connect();
  ASSERT_TRUE(up.waitFor([&] { return up.open; })) << "no open through the SOCKS5 proxy";
  EXPECT_EQ(wsProxy.connections(), 1);
  ASSERT_EQ(wsProxy.targets().size(), 1u);
  EXPECT_EQ("ws://" + wsProxy.targets()[0] + "/ws/chat", server.url());
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    EXPECT_EQ(server.wsHeaders["Origin"], "https://web.whatsapp.com");
    EXPECT_EQ(server.wsHeaders["X-Client"], "baileys-cpp-test");
  }

  // upload + download of an encrypted blob, both through the HTTP proxy
  const Bytes plain = patterned(100'000, 3);
  const utils::EncryptedMedia enc = utils::encryptMedia(plain, "document");
  const utils::MediaUploadResult upl =
      sock->waUploadToServer(enc.encrypted, "document", base64Encode(enc.fileEncSha256));
  {
    std::lock_guard<std::mutex> lk(media.mtx);
    EXPECT_EQ(media.uploadHeaders["X-Client"], "baileys-cpp-test");
    EXPECT_EQ(media.uploadHeaders["Origin"], "https://web.whatsapp.com");
  }
  WAMessage msg;
  msg.key.remoteJid = "15550001111@s.whatsapp.net";
  msg.key.id = "PROXYDOC";
  auto* doc = msg.mutableMessage()->mutable_documentmessage();
  doc->set_url(upl.mediaUrl);
  doc->set_directpath(upl.directPath);
  doc->set_mediakey(toStr(enc.mediaKey));
  doc->set_fileencsha256(toStr(enc.fileEncSha256));
  doc->set_filesha256(toStr(enc.fileSha256));
  doc->set_filelength(enc.fileLength);
  EXPECT_EQ(sock->downloadMediaMessage(msg), plain);
  EXPECT_EQ(httpProxy.connections(), 2);
  for (const auto& t : httpProxy.targets()) EXPECT_EQ(t, media.host());
  sock.reset();
  std::filesystem::remove_all(folder);
}

// Config::userDevicesCache / callOfferCache / msgRetryCounterCache /
// placeholderResendCache, makeSignalRepository and logger replace the
// socket's own.
namespace {
template <class V>
struct CountingCache : utils::CacheStore<V> {
  std::mutex m;
  std::map<std::string, V> data;
  int gets = 0, sets = 0, dels = 0;
  std::optional<V> get(const std::string& k) override {
    std::lock_guard<std::mutex> lk(m);
    ++gets;
    auto it = data.find(k);
    return it == data.end() ? std::nullopt : std::optional<V>(it->second);
  }
  void set(const std::string& k, const V& v) override {
    std::lock_guard<std::mutex> lk(m);
    ++sets;
    data[k] = v;
  }
  void del(const std::string& k) override {
    std::lock_guard<std::mutex> lk(m);
    ++dels;
    data.erase(k);
  }
  void flushAll() override {
    std::lock_guard<std::mutex> lk(m);
    data.clear();
  }
};

struct CountingRepository : signal::SignalRepository {
  using SignalRepository::SignalRepository;
  std::atomic<int> encrypts{0}, injects{0};
  Encrypted encryptMessage(const std::string& jid, const Bytes& data) override {
    ++encrypts;
    return SignalRepository::encryptMessage(jid, data);
  }
  void injectE2ESession(const std::string& jid, const signal::PreKeyBundle& b) override {
    ++injects;
    SignalRepository::injectE2ESession(jid, b);
  }
};
}  // namespace

// keepAliveIntervalMs = 0: the app drives the pings (the N9 aligns them with
// its IP heartbeat) — baileys sends none itself and does not drop a quiet
// connection; sendKeepAlive() works from any thread.
TEST(E2E, KeepAliveDrivenFromOutside) {
  FakeWaServer server(Scenario::Normal);
  const auto folder = tempDir("wa_e2e_keepalive");
  {
    auth::MultiFileAuthState pairingAuth(folder);
    runPairing(server, pairingAuth);
  }
  auth::MultiFileAuthState auth(folder);
  auth::Config cfg = noHistoryConfig(server);
  cfg.keepAliveIntervalMs = 0;
  auto sock = socket::makeWASocket(cfg, auth.state());
  Updates up;
  sock->ev.on<socket::ConnectionUpdate>(std::ref(up));
  sock->connect();
  ASSERT_TRUE(up.waitFor([&] { return up.open; }));
  auto pings = [&] {
    std::lock_guard<std::mutex> lk(server.mtx_);
    return std::count_if(server.received.begin(), server.received.end(), [](const BinaryNode& n) {
      return n.tag == "iq" && binary::attrOr(n, "xmlns") == "w:p";
    });
  };
  std::this_thread::sleep_for(std::chrono::milliseconds(6500));  // past interval + 5 s
  EXPECT_EQ(pings(), 0);
  EXPECT_TRUE(sock->isOpen());
  std::thread([&] { sock->sendKeepAlive(); }).join();
  EXPECT_TRUE(server.waitForNode([](const BinaryNode& n) { return n.tag == "iq" && binary::attrOr(n, "xmlns") == "w:p"; },
                                 std::chrono::seconds(5)));
  std::this_thread::sleep_for(std::chrono::milliseconds(200));  // the pong
  EXPECT_LT(sock->sinceLastReceived(), std::chrono::milliseconds(2000));
  sock.reset();
  std::filesystem::remove_all(folder);
}

TEST(E2E, UsesConfiguredCachesRepositoryAndLogger) {
  FakeWaServer server(Scenario::Normal);
  FakeMediaServer media;
  const auto folder = tempDir("wa_e2e_pluggable");
  {
    auth::MultiFileAuthState pairingAuth(folder);
    runPairing(server, pairingAuth);
  }
  const std::string peerJid = "15550009999@s.whatsapp.net";
  BundlePeer peer;
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.usyncDevices["15551234567@s.whatsapp.net"] = {12};
    server.usyncDevices[peerJid] = {0};
    server.usyncLids[peerJid] = "88880009999@lid";
    server.keyBundles["88880009999@lid"] = peer.bundle();
    server.mediaHost = media.host();
  }
  auto devices = std::make_shared<CountingCache<std::vector<JidWithDevice>>>();
  auto calls = std::make_shared<CountingCache<WACallEvent>>();
  auto retries = std::make_shared<CountingCache<int>>();
  auto placeholders = std::make_shared<CountingCache<std::optional<WAMessage>>>();
  CountingRepository* repo = nullptr;
  std::mutex logMtx;
  std::vector<std::string> logged;

  auth::MultiFileAuthState auth(folder);
  auth::Config cfg = noHistoryConfig(server);
  cfg.userDevicesCache = devices;
  cfg.callOfferCache = calls;
  cfg.msgRetryCounterCache = retries;
  cfg.placeholderResendCache = placeholders;
  cfg.makeSignalRepository = [&](signal::SignalRepository::CredsProvider creds, auth::TransactionalKeyStore& keys,
                                 signal::LIDMappingStore::PnToLidFn pnToLid) {
    auto r = std::make_unique<CountingRepository>(std::move(creds), keys, std::move(pnToLid));
    repo = r.get();
    return r;
  };
  cfg.mediaUrlScheme = "http";
  const Bytes thumbJpeg{0xFF, 0xD8, 0xFF, 0xD9};
  std::atomic<int> thumbCalls{0};
  cfg.videoThumbnailer =
      utils::makeVideoThumbnailer([&](const utils::VideoSource& v, int width) -> std::optional<Bytes> {
        ++thumbCalls;
        EXPECT_EQ(width, 32);
        EXPECT_FALSE(v.data.empty());
        return thumbJpeg;
      });
  cfg.logger = [&](log::Level, const std::string& msg) {
    std::lock_guard<std::mutex> lk(logMtx);
    logged.push_back(msg);
  };
  const log::Level oldLevel = log::level();
  log::setLevel(log::Level::Debug);
  MessageEvents events;
  auto sock = socket::makeWASocket(cfg, auth.state());
  sock->ev.on<socket::CredsUpdate>([&](const socket::CredsUpdate&) { auth.saveCreds(); });
  events.attach(*sock);
  sock->connect();
  ASSERT_TRUE(events.waitFor([&] { return events.open; }));
  ASSERT_TRUE(repo);
  EXPECT_EQ(&sock->signalRepository(), repo);

  utils::AnyMessageContent text;
  text.text = "through my repository";
  const WAMessage sent = sock->sendMessage(peerJid, text);
  auto stanza = server.waitForNode(
      [&](const BinaryNode& n) { return n.tag == "message" && binary::attrOr(n, "id") == sent.key.id; });
  ASSERT_TRUE(stanza);
  EXPECT_EQ(peer.open(*stanza, peerJid, FakeWaServer::kJid).extendedtextmessage().text(), "through my repository");
  // a video: the thumbnail comes from Config::videoThumbnailer
  utils::AnyMessageContent clip;
  utils::MediaMessageInput videoIn;
  videoIn.media = utils::MediaInput::fromBytes(patterned(5000, 5));
  clip.video = videoIn;
  const WAMessage sentVideo = sock->sendMessage(peerJid, clip);
  auto videoStanza = server.waitForNode(
      [&](const BinaryNode& n) { return n.tag == "message" && binary::attrOr(n, "id") == sentVideo.key.id; });
  ASSERT_TRUE(videoStanza);
  const proto::Message gotVideo = peer.open(*videoStanza, peerJid, FakeWaServer::kJid);
  EXPECT_EQ(gotVideo.videomessage().jpegthumbnail(), std::string(thumbJpeg.begin(), thumbJpeg.end()));
  EXPECT_EQ(thumbCalls.load(), 1);
  EXPECT_GE(repo->encrypts.load(), 1);
  EXPECT_EQ(repo->injects.load(), 1);  // the peer's pre-key bundle
  {
    std::lock_guard<std::mutex> lk(devices->m);
    EXPECT_GE(devices->sets, 1);
    EXPECT_TRUE(devices->data.count("15550009999"));
  }

  server.deliver(
      {"call",
       {{"from", peerJid}, {"id", "CALLX"}, {"t", "1700000107"}},
       std::vector<BinaryNode>{BinaryNode{
           "offer", {{"call-id", "c-9"}, {"call-creator", peerJid}}, std::vector<BinaryNode>{binary::node("audio")}}}});
  ASSERT_TRUE(events.waitFor([&] { return !events.calls.empty(); }));
  {
    std::lock_guard<std::mutex> lk(calls->m);
    EXPECT_TRUE(calls->data.count("c-9"));
  }
  // an undecryptable message: a retry receipt is counted in our cache
  server.deliver({"message",
                  {{"from", "15550008888@s.whatsapp.net"}, {"id", "BADX"}, {"t", "1700000108"}, {"type", "text"}},
                  std::vector<BinaryNode>{binary::node("enc", {{"v", "2"}, {"type", "msg"}}, Bytes{1, 2, 3})}});
  ASSERT_TRUE(server.waitForNode(
      [&](const BinaryNode& n) { return n.tag == "receipt" && binary::attrOr(n, "type") == "retry"; }));
  {
    std::lock_guard<std::mutex> lk(retries->m);
    EXPECT_GE(retries->sets, 1);
  }
  sock.reset();
  log::setLevel(oldLevel);
  {
    std::lock_guard<std::mutex> lk(logMtx);
    EXPECT_FALSE(logged.empty());  // the socket's threads logged into Config::logger
  }
  std::filesystem::remove_all(folder);
}
