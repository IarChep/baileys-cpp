// Fake WhatsApp server for offline end-to-end runs (tests/test_e2e.cpp and
// bench/load_bench.cpp): the server side of Noise XX with a test certificate
// chain, pairing, login and a small directory (USync, pre-key bundles,
// groups, media host). Uses gtest assertions; include in one file per binary.
#pragma once
#include <gtest/gtest.h>
#include <ixwebsocket/IXWebSocketServer.h>

#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include "wa_proto.h"
#include "auth/auth_state.h"
#include "binary/binary.h"
#include "binary/node_utils.h"
#include "crypto/cipher.h"
#include "crypto/curve.h"
#include "signal/repository.h"
#include "socket_compat.h"
#include "socket/make_socket.h"
#include "socket/socket.h"
#include "types/events.h"
#include "utils/generics.h"

using namespace wa;

using namespace std::chrono_literals;
using binary::BinaryNode;

namespace wa_test {

// How long a test waits for the client to get somewhere. A relogin writes 812
// pre-key files, each flushed to disk: ~4 s of the ~6 s it takes on Windows
// (FlushFileBuffers), with outliers past 10 s. Only a failing test waits it out.
inline constexpr std::chrono::seconds kWait{30};

inline Bytes toBytes(const std::string& s) { return Bytes(s.begin(), s.end()); }
inline std::string toStr(const Bytes& b) { return std::string(b.begin(), b.end()); }
inline Bytes cat(std::initializer_list<Bytes> parts) {
  Bytes out;
  for (const auto& p : parts) out.insert(out.end(), p.begin(), p.end());
  return out;
}
inline Bytes iv(uint32_t c) {
  Bytes v(12, 0);
  v[8] = c >> 24;
  v[9] = c >> 16;
  v[10] = c >> 8;
  v[11] = c;
  return v;
}

// Server half of the Noise XX handshake (mirror of noise-handler.ts).
struct ServerNoise {
  Bytes hash, salt, key;
  uint32_t counter = 0;
  bool transport = false;
  Bytes txEnc, txDec;
  uint32_t writeCounter = 0, readCounter = 0;

  ServerNoise() {
    const char mode[] = "Noise_XX_25519_AESGCM_SHA256\0\0\0";  // + implicit NUL = 32
    hash = Bytes(mode, mode + 32);
    salt = key = hash;
  }
  void authenticate(const Bytes& d) { hash = crypto::sha256(cat({hash, d})); }
  void mixIntoKey(const Bytes& d) {
    Bytes k = crypto::hkdf(d, 64, salt, {});
    salt.assign(k.begin(), k.begin() + 32);
    key.assign(k.begin() + 32, k.end());
    counter = 0;
  }
  Bytes encrypt(const Bytes& pt) {
    if (transport) return crypto::aesGcmEncrypt(pt, txEnc, iv(writeCounter++), {});
    Bytes ct = crypto::aesGcmEncrypt(pt, key, iv(counter++), hash);
    authenticate(ct);
    return ct;
  }
  Bytes decrypt(const Bytes& ct) {
    if (transport) return crypto::aesGcmDecrypt(ct, txDec, iv(readCounter++), {}).value();
    Bytes pt = crypto::aesGcmDecrypt(ct, key, iv(counter++), hash).value();
    authenticate(ct);
    return pt;
  }
  void finishInit() {
    Bytes k = crypto::hkdf({}, 64, salt, {});
    txDec.assign(k.begin(), k.begin() + 32);  // client's write key
    txEnc.assign(k.begin() + 32, k.end());    // client's read key
    transport = true;
  }
};

enum class Scenario { Normal, BadHmac, LoggedOut };

// What the phone knows after scanning: parsed from the QR string.
struct QrData {
  std::string ref, noiseKeyB64, identityKeyB64, advB64, platform;
};
inline QrData parseQr(const std::string& qr) {
  const std::string prefix = "https://wa.me/settings/linked_devices#";
  EXPECT_EQ(qr.rfind(prefix, 0), 0u);
  std::vector<std::string> parts;
  std::stringstream ss(qr.substr(prefix.size()));
  for (std::string p; std::getline(ss, p, ',');) parts.push_back(p);
  EXPECT_EQ(parts.size(), 5u);
  parts.resize(5);
  return {parts[0], parts[1], parts[2], parts[3], parts[4]};
}

class FakeWaServer {
 public:
  static constexpr const char* kJid = "15551234567:12@s.whatsapp.net";
  static constexpr const char* kLid = "123456789:12@lid";
  std::map<std::string, std::string> wsHeaders;  // of the last WebSocket upgrade

  explicit FakeWaServer(Scenario scenario) : scenario_(scenario), port_(freePort()), server_(port_, "127.0.0.1") {
    root_ = crypto::generateKeyPair();
    intermediate_ = crypto::generateKeyPair();
    static_ = crypto::generateKeyPair();
    account_ = crypto::generateKeyPair();

    server_.setOnClientMessageCallback(
        [this](std::shared_ptr<ix::ConnectionState>, ix::WebSocket& ws, const ix::WebSocketMessagePtr& msg) {
          std::lock_guard<std::mutex> lk(mtx_);
          if (msg->type == ix::WebSocketMessageType::Open) {
            wsHeaders.clear();
            for (const auto& [k, v] : msg->openInfo.headers) wsHeaders[k] = v;
            return;
          }
          if (msg->type == ix::WebSocketMessageType::Close) {
            conns_.erase(&ws);  // the address may be reused by the next client
            if (pairingWs_ == &ws) pairingWs_ = nullptr;
            if (loginWs_ == &ws) loginWs_ = nullptr;
            return;
          }
          if (msg->type != ix::WebSocketMessageType::Message) return;
          try {
            onBytes(ws, toBytes(msg->str));
          } catch (const std::exception& e) {
            ADD_FAILURE() << "fake server: " << e.what();
          }
        });
    auto res = server_.listen();
    if (!res.first) throw std::runtime_error("listen failed: " + res.second);
    server_.start();
  }
  ~FakeWaServer() { server_.stop(); }

  std::string url() const { return "ws://127.0.0.1:" + std::to_string(port_) + "/ws/chat"; }
  const Bytes& rootKey() const { return root_.pub; }

  // Phone side: scan the QR and send pair-success on the pairing connection.
  void pair(const std::string& qr) {
    std::lock_guard<std::mutex> lk(mtx_);
    ASSERT_NE(pairingWs_, nullptr);
    QrData q = parseQr(qr);
    EXPECT_EQ(q.ref, "ref-1");
    EXPECT_EQ(q.platform, "1");  // Chrome
    pairLocked(base64Decode(q.identityKeyB64), base64Decode(q.advB64));
  }
  // Phone side, pairing-code login: the identity + ADV secret came from the
  // link-code exchange instead of a QR.
  void pairWith(const Bytes& companionIdentityPub, const Bytes& advSecret) {
    std::lock_guard<std::mutex> lk(mtx_);
    pairLocked(companionIdentityPub, advSecret);
  }
  void pairLocked(const Bytes& companionIdentityPub, const Bytes& advSecret) {
    ASSERT_NE(pairingWs_, nullptr);
    identityPub_ = companionIdentityPub;

    proto::ADVDeviceIdentity di;
    di.set_rawid(1234);
    di.set_timestamp(1700000000);
    di.set_keyindex(3);
    Bytes deviceDetails = toBytes(di.SerializeAsString());

    proto::ADVSignedDeviceIdentity signedId;
    signedId.set_details(toStr(deviceDetails));
    signedId.set_accountsignaturekey(toStr(account_.pub));
    signedId.set_accountsignature(toStr(crypto::sign(account_.priv, cat({{6, 0}, deviceDetails, identityPub_}))));
    Bytes details = toBytes(signedId.SerializeAsString());

    proto::ADVSignedDeviceIdentityHMAC hmacMsg;
    hmacMsg.set_details(toStr(details));
    Bytes hmac = crypto::hmacSha256(advSecret, details);
    if (scenario_ == Scenario::BadHmac) hmac[0] ^= 1;
    hmacMsg.set_hmac(toStr(hmac));

    BinaryNode pairSuccess{"pair-success",
                           {},
                           std::vector<BinaryNode>{
                               {"device-identity", {}, toBytes(hmacMsg.SerializeAsString())},
                               {"platform", {{"name", "android"}}, std::monostate{}},
                               {"device", {{"jid", kJid}, {"lid", kLid}}, std::monostate{}},
                           }};
    sendNode(
        *pairingWs_,
        {"iq", {{"from", "s.whatsapp.net"}, {"type", "set"}, {"id", "pair-1"}}, std::vector<BinaryNode>{pairSuccess}});
  }

  // --- observations for assertions (read after the flow finished) ---
  std::mutex mtx_;
  int connections = 0;
  std::optional<proto::ClientPayload> registration, login;
  bool pairDeviceAcked = false;
  bool deviceSignatureValid = false;
  std::string replyKeyIndex;
  bool gotActiveIq = false;
  size_t uploadedPreKeys = 0;
  std::vector<size_t> preKeyUploads;
  bool gotDigest = false;
  // The client's pre-key bundle, as a peer would fetch it (first upload).
  std::optional<signal::PreKeyBundle> clientBundle;
  std::vector<signal::PreKeyBundle> clientBundles;  // one per uploaded one-time pre-key
  // Every stanza the logged-in client sent (after the handshake).
  std::vector<BinaryNode> received;
  std::condition_variable receivedCv;

  // Directory the fake server answers from (set by tests, under mtx_):
  // USync device ids per user JID, pre-key bundles (<user> children) per
  // device JID, and <group> nodes per group JID.
  std::map<std::string, std::vector<int>> usyncDevices;
  std::map<std::string, std::string> usyncLids;  // PN user JID -> LID
  std::map<std::string, std::vector<BinaryNode>> keyBundles;
  std::map<std::string, BinaryNode> groups;
  std::string mediaHost;  // media_conn <host hostname=..>
  // Called for every stanza from the logged-in client (under mtx_); a
  // returned node is sent back to it.
  std::function<std::optional<BinaryNode>(const BinaryNode&)> stanzaHook;
  // Answers an <iq> get/set itself (under mtx_): the returned children form
  // the result, skipping the built-in handlers.
  std::function<std::optional<std::vector<BinaryNode>>(const BinaryNode&)> iqHook;

  // Sends a stanza to the logged-in client.
  void deliver(const BinaryNode& n) {
    std::lock_guard<std::mutex> lk(mtx_);
    ASSERT_NE(loginWs_, nullptr);
    sendNode(*loginWs_, n);
  }
  // Waits for a stanza from the client matching `pred`; returns a copy.
  template <class Pred>
  std::optional<BinaryNode> waitForNode(Pred pred, std::chrono::seconds t = kWait) {
    std::unique_lock<std::mutex> lk(mtx_);
    std::optional<BinaryNode> found;
    receivedCv.wait_for(lk, t, [&]() {
      for (const BinaryNode& n : received)
        if (pred(n)) {
          found = n;
          return true;
        }
      return false;
    });
    return found;
  }

 private:
  struct Conn {
    ServerNoise noise;
    Bytes in;
    bool introStripped = false;
    int stage = 0;  // 0 hello, 1 finish, 2 transport
    crypto::KeyPair eph;
  };

  void sendFrame(ix::WebSocket& ws, const Bytes& payload) {
    Bytes frame{uint8_t(payload.size() >> 16), uint8_t(payload.size() >> 8), uint8_t(payload.size())};
    frame.insert(frame.end(), payload.begin(), payload.end());
    ws.sendBinary(toStr(frame));
  }
  void sendNode(ix::WebSocket& ws, const BinaryNode& n) {
    sendFrame(ws, conns_[&ws].noise.encrypt(binary::encodeBinaryNode(n)));
  }

  void onBytes(ix::WebSocket& ws, Bytes data) {
    Conn& c = conns_[&ws];
    c.in.insert(c.in.end(), data.begin(), data.end());
    if (!c.introStripped) {
      if (c.in.size() < 4) return;
      EXPECT_EQ(Bytes(c.in.begin(), c.in.begin() + 4), (Bytes{'W', 'A', 6, 3}));
      c.noise.authenticate(Bytes(c.in.begin(), c.in.begin() + 4));
      c.in.erase(c.in.begin(), c.in.begin() + 4);
      c.introStripped = true;
    }
    while (c.in.size() >= 3) {
      size_t len = (c.in[0] << 16) | (c.in[1] << 8) | c.in[2];
      if (c.in.size() < len + 3) return;
      Bytes frame(c.in.begin() + 3, c.in.begin() + 3 + len);
      c.in.erase(c.in.begin(), c.in.begin() + 3 + len);
      onFrame(ws, c, frame);
    }
  }

  void onFrame(ix::WebSocket& ws, Conn& c, const Bytes& frame) {
    if (c.stage == 0) {
      proto::HandshakeMessage hello;
      ASSERT_TRUE(hello.ParseFromArray(frame.data(), int(frame.size())));
      Bytes clientEph = toBytes(hello.clienthello().ephemeral());
      c.noise.authenticate(clientEph);

      c.eph = crypto::generateKeyPair();
      c.noise.authenticate(c.eph.pub);
      c.noise.mixIntoKey(crypto::sharedKey(c.eph.priv, clientEph).value());
      Bytes staticEnc = c.noise.encrypt(static_.pub);
      c.noise.mixIntoKey(crypto::sharedKey(static_.priv, clientEph).value());
      Bytes certEnc = c.noise.encrypt(toBytes(certChain().SerializeAsString()));

      proto::HandshakeMessage sh;
      sh.mutable_serverhello()->set_ephemeral(toStr(c.eph.pub));
      sh.mutable_serverhello()->set_static_(toStr(staticEnc));
      sh.mutable_serverhello()->set_payload(toStr(certEnc));
      sendFrame(ws, toBytes(sh.SerializeAsString()));
      c.stage = 1;
      return;
    }
    if (c.stage == 1) {
      proto::HandshakeMessage fin;
      ASSERT_TRUE(fin.ParseFromArray(frame.data(), int(frame.size())));
      Bytes clientStatic = c.noise.decrypt(toBytes(fin.clientfinish().static_()));
      c.noise.mixIntoKey(crypto::sharedKey(c.eph.priv, clientStatic).value());
      proto::ClientPayload payload;
      ASSERT_TRUE(payload.ParseFromString(toStr(c.noise.decrypt(toBytes(fin.clientfinish().payload())))));
      c.noise.finishInit();
      c.stage = 2;
      ++connections;

      if (payload.has_devicepairingdata()) {
        registration = payload;
        pairingWs_ = &ws;
        BinaryNode pairDevice{
            "pair-device", {}, std::vector<BinaryNode>{{"ref", {}, toBytes("ref-1")}, {"ref", {}, toBytes("ref-2")}}};
        sendNode(
            ws,
            {"iq", {{"from", "s.whatsapp.net"}, {"type", "set"}, {"id", "pd-1"}}, std::vector<BinaryNode>{pairDevice}});
      } else {
        login = payload;
        loginWs_ = &ws;
        if (scenario_ == Scenario::LoggedOut) {
          sendNode(ws, {"failure", {{"reason", "401"}, {"location", "rva"}}, std::monostate{}});
        } else {
          sendNode(ws, {"success", {{"lid", "123456789@lid"}, {"t", "1700000000"}}, std::monostate{}});
          // as WhatsApp does once the offline backlog is delivered
          sendNode(
              ws,
              {"ib", {{"from", "s.whatsapp.net"}}, std::vector<BinaryNode>{binary::node("offline", {{"count", "0"}})}});
        }
      }
      return;
    }

    BinaryNode node = binary::decodeBinaryNode(c.noise.decrypt(frame)).value();
    received.push_back(node);
    receivedCv.notify_all();
    if (stanzaHook) {
      if (auto out = stanzaHook(node)) sendNode(ws, *out);
    }
    auto attr = [&](const char* k) {
      auto it = node.attrs.find(k);
      return it == node.attrs.end() ? std::string() : it->second;
    };
    if (iqHook && node.tag == "iq" && (attr("type") == "get" || attr("type") == "set")) {
      if (auto children = iqHook(node)) {
        reply(ws, node, std::move(*children));
        return;
      }
    }
    if (node.tag == "iq" && attr("id") == "pd-1" && attr("type") == "result") {
      pairDeviceAcked = true;
    } else if (node.tag == "iq" && attr("id") == "pair-1" && attr("type") == "result") {
      const BinaryNode* sign = binary::getChild(node, "pair-device-sign");
      const BinaryNode* id = sign ? binary::getChild(*sign, "device-identity") : nullptr;
      ASSERT_NE(id, nullptr);
      replyKeyIndex = id->attrs.at("key-index");
      proto::ADVSignedDeviceIdentity acc;
      ASSERT_TRUE(acc.ParseFromString(toStr(std::get<Bytes>(id->content))));
      EXPECT_FALSE(acc.has_accountsignaturekey());  // stripped in the reply
      Bytes msg = cat({{6, 1}, toBytes(acc.details()), identityPub_, account_.pub});
      deviceSignatureValid = crypto::verify(identityPub_, msg, toBytes(acc.devicesignature()));
      // As WA does: restart the stream so the client logs in with its new identity.
      sendNode(ws, {"stream:error", {{"code", "515"}}, std::monostate{}});
      ws.close();
    } else if (node.tag == "iq" && attr("xmlns") == "passive") {
      gotActiveIq = binary::getChild(node, "active") != nullptr;
      reply(ws, node, {});
    } else if (node.tag == "iq" && attr("xmlns") == "encrypt" && binary::getChild(node, "count")) {
      reply(ws, node, {binary::node("count", {{"value", "0"}})});  // fresh account: no pre-keys
    } else if (node.tag == "iq" && attr("xmlns") == "encrypt" && binary::getChild(node, "list")) {
      const auto keys = binary::getChildren(*binary::getChild(node, "list"), "key");
      uploadedPreKeys = keys.size();
      preKeyUploads.push_back(keys.size());
      const BinaryNode* skey = binary::getChild(node, "skey");
      EXPECT_TRUE(skey);
      EXPECT_EQ(binary::getChildBuffer(node, "type"), (Bytes{5}));
      if (!clientBundle && skey && !keys.empty()) {
        auto be = [](const Bytes& b) {
          uint32_t v = 0;
          for (uint8_t x : b) v = (v << 8) | x;
          return v;
        };
        signal::PreKeyBundle b;
        b.registrationId = be(*binary::getChildBuffer(node, "registration"));
        b.identityKey = crypto::signalPubKey(*binary::getChildBuffer(node, "identity"));
        b.signedPreKey.keyId = be(*binary::getChildBuffer(*skey, "id"));
        b.signedPreKey.publicKey = crypto::signalPubKey(*binary::getChildBuffer(*skey, "value"));
        b.signedPreKey.signature = *binary::getChildBuffer(*skey, "signature");
        for (const BinaryNode* k : keys) {
          b.preKey = signal::PreKeyBundle::OneTimePreKey{be(*binary::getChildBuffer(*k, "id")),
                                                         crypto::signalPubKey(*binary::getChildBuffer(*k, "value"))};
          clientBundles.push_back(b);
        }
        clientBundle = clientBundles.front();
      }
      reply(ws, node, {});
    } else if (node.tag == "iq" && attr("xmlns") == "encrypt" && binary::getChild(node, "digest")) {
      gotDigest = true;
      reply(ws, node, {binary::node("digest")});
    } else if (node.tag == "iq" && attr("xmlns") == "encrypt" && binary::getChild(node, "key")) {
      std::vector<BinaryNode> users;
      for (const BinaryNode* u : binary::getChildren(*binary::getChild(node, "key"), "user")) {
        const std::string jid = u->attrs.at("jid");
        auto it = keyBundles.find(jid);
        if (it == keyBundles.end()) {
          users.push_back(BinaryNode{
              "user",
              {{"jid", jid}},
              std::vector<BinaryNode>{binary::node("error", {{"code", "404"}, {"text", "item-not-found"}})}});
        } else {
          users.push_back(BinaryNode{"user", {{"jid", jid}}, it->second});
        }
      }
      reply(ws, node, {binary::node("list", {}, std::move(users))});
    } else if (node.tag == "iq" && attr("xmlns") == "usync") {
      const BinaryNode* usync = binary::getChild(node, "usync");
      const BinaryNode* list = usync ? binary::getChild(*usync, "list") : nullptr;
      std::vector<BinaryNode> users;
      if (list) {
        for (const BinaryNode* u : binary::getChildren(*list, "user")) {
          const std::string jid = u->attrs.at("jid");
          std::vector<BinaryNode> devs;
          for (int d : usyncDevices[jid]) {
            BinaryNode dn = binary::node("device", {{"id", std::to_string(d)}});
            if (d != 0) dn.attrs["key-index"] = "1";
            devs.push_back(dn);
          }
          std::vector<BinaryNode> protocols{
              binary::node("devices", {}, std::vector<BinaryNode>{binary::node("device-list", {}, devs)})};
          if (usyncLids.count(jid)) protocols.push_back(binary::node("lid", {{"val", usyncLids[jid]}}));
          users.push_back(BinaryNode{"user", {{"jid", jid}}, std::move(protocols)});
        }
      }
      BinaryNode resultList = binary::node("list", {}, std::move(users));
      reply(ws, node, {binary::node("usync", {}, std::vector<BinaryNode>{resultList})});
    } else if (node.tag == "iq" && attr("xmlns") == "w:m" && binary::getChild(node, "media_conn")) {
      reply(ws, node,
            {BinaryNode{"media_conn",
                        {{"auth", "MEDIA-AUTH"}, {"ttl", "300"}},
                        std::vector<BinaryNode>{binary::node("host", {{"hostname", mediaHost}})}}});
    } else if (node.tag == "iq" && attr("xmlns") == "w:g2" && groups.count(attr("to"))) {
      reply(ws, node, {groups.at(attr("to"))});
    } else if (node.tag == "iq" && (attr("type") == "get" || attr("type") == "set")) {
      reply(ws, node, {});  // anything else: an empty result
    }
  }

  void reply(ix::WebSocket& ws, const BinaryNode& request, std::vector<BinaryNode> children) {
    BinaryNode r{
        "iq", {{"from", "s.whatsapp.net"}, {"type", "result"}, {"id", request.attrs.at("id")}}, std::monostate{}};
    if (!children.empty()) r.content = std::move(children);
    sendNode(ws, r);
  }

  proto::CertChain certChain() {
    proto::CertChain_NoiseCertificate_Details interDetails;
    interDetails.set_serial(1);
    interDetails.set_issuerserial(0);  // WA_CERT_DETAILS.SERIAL
    interDetails.set_key(toStr(intermediate_.pub));
    std::string interBytes = interDetails.SerializeAsString();

    proto::CertChain_NoiseCertificate_Details leafDetails;
    leafDetails.set_serial(2);
    leafDetails.set_issuerserial(1);
    leafDetails.set_key(toStr(static_.pub));
    std::string leafBytes = leafDetails.SerializeAsString();

    proto::CertChain chain;
    chain.mutable_intermediate()->set_details(interBytes);
    chain.mutable_intermediate()->set_signature(toStr(crypto::sign(root_.priv, toBytes(interBytes))));
    chain.mutable_leaf()->set_details(leafBytes);
    chain.mutable_leaf()->set_signature(toStr(crypto::sign(intermediate_.priv, toBytes(leafBytes))));
    return chain;
  }

  // IXWebSocketServer cannot listen on port 0, so ask the kernel for a free one.
  static int freePort() {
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

  Scenario scenario_;
  int port_;
  ix::WebSocketServer server_;
  crypto::KeyPair root_, intermediate_, static_, account_;
  Bytes identityPub_;
  std::map<ix::WebSocket*, Conn> conns_;
  ix::WebSocket* pairingWs_ = nullptr;
  ix::WebSocket* loginWs_ = nullptr;
};

// Collects connection updates from the socket's threads.
struct Updates {
  std::mutex m;
  std::condition_variable cv;
  std::vector<std::string> qrs;
  bool open = false, newLogin = false;

  void operator()(const socket::ConnectionUpdate& u) {
    std::lock_guard<std::mutex> lk(m);
    if (u.qr) qrs.push_back(*u.qr);
    if (u.isNewLogin) newLogin = true;
    if (u.connection == "open") open = true;
    cv.notify_all();
  }
  template <class Pred>
  bool waitFor(Pred p, std::chrono::seconds t = kWait) {
    std::unique_lock<std::mutex> lk(m);
    return cv.wait_for(lk, t, p);
  }
};

inline auth::Config testConfig(const FakeWaServer& s) {
  auth::Config cfg;
  cfg.waWebSocketUrl = s.url();
  cfg.noiseCertRootKey = s.rootKey();
  cfg.connectTimeoutMs = 5'000;
  return cfg;
}

// Like a client that does not wait for history: no 20 s AwaitingInitialSync
// buffer on the first connection after pairing (the fake phone sends none).
inline auth::Config noHistoryConfig(const FakeWaServer& s) {
  auth::Config cfg = testConfig(s);
  cfg.shouldSyncHistoryMessage = [](const proto::Message_HistorySyncNotification&) { return false; };
  return cfg;
}

inline std::filesystem::path tempDir(const char* name) {
  auto p = std::filesystem::temp_directory_path() / name;
  std::filesystem::remove_all(p);
  return p;
}

// Runs the pairing connection like main(): creds persisted on every update.
inline std::pair<socket::NextAction, auth::AuthCreds> runPairing(FakeWaServer& server, auth::MultiFileAuthState& auth,
                                                                 std::optional<int>* reason = nullptr) {
  Updates up;
  socket::WASocket sock(testConfig(server), auth.state());
  sock.ev.on<socket::CredsUpdate>([&](const socket::CredsUpdate&) { auth.saveCreds(); });
  sock.ev.on<socket::ConnectionUpdate>(std::ref(up));
  sock.connect();
  EXPECT_TRUE(up.waitFor([&] { return !up.qrs.empty(); })) << "no QR emitted";
  std::string qr;
  {
    std::lock_guard<std::mutex> lk(up.m);
    if (!up.qrs.empty()) qr = up.qrs.front();
  }
  if (!qr.empty()) server.pair(qr);
  socket::NextAction next = sock.waitForClose();
  if (reason) *reason = sock.lastDisconnectReason();
  return {next, sock.creds()};
}

}  // namespace wa_test

namespace wa_test {

// Collects message-layer events from the socket's worker.
struct MessageEvents {
  std::mutex m;
  std::condition_variable cv;
  std::vector<MessagesUpsert> upserts;
  std::vector<MessagesUpdate> updates;
  std::vector<CallUpdate> calls;
  std::vector<GroupsUpdate> groups;
  std::vector<ContactsUpdate> contacts;
  bool open = false;

  void attach(socket::WASocket& sock) {
    sock.ev.on<MessagesUpsert>([this](const MessagesUpsert& e) { add(upserts, e); });
    sock.ev.on<MessagesUpdate>([this](const MessagesUpdate& e) { add(updates, e); });
    sock.ev.on<CallUpdate>([this](const CallUpdate& e) { add(calls, e); });
    sock.ev.on<GroupsUpdate>([this](const GroupsUpdate& e) { add(groups, e); });
    sock.ev.on<ContactsUpdate>([this](const ContactsUpdate& e) { add(contacts, e); });
    sock.ev.on<socket::ConnectionUpdate>([this](const socket::ConnectionUpdate& u) {
      std::lock_guard<std::mutex> lk(m);
      if (u.connection == "open") open = true;
      cv.notify_all();
    });
  }
  template <class T>
  void add(std::vector<T>& v, const T& e) {
    std::lock_guard<std::mutex> lk(m);
    v.push_back(e);
    cv.notify_all();
  }
  template <class Pred>
  bool waitFor(Pred p, std::chrono::seconds t = kWait) {
    std::unique_lock<std::mutex> lk(m);
    return cv.wait_for(lk, t, p);
  }
  const WAMessage* upsertWithId(const std::string& id) {
    for (const auto& u : upserts)
      for (const auto& msg : u.messages)
        if (msg.key.id == id) return &msg;
    return nullptr;
  }
};

// A contact's phone: its own identity and Signal store.
struct Peer {
  auth::AuthCreds creds = auth::initAuthCreds();
  std::shared_ptr<auth::MemoryKeyStore> mem = std::make_shared<auth::MemoryKeyStore>();
  auth::TransactionalKeyStore keys{mem};
  signal::SignalRepository repo{[this]() { return creds; }, keys};

  Bytes encode(const proto::Message& m) { return utils::encodeWAMessage(m); }
};

// A contact whose pre-key bundle the fake server hands out.
struct BundlePeer : Peer {
  BundlePeer() {
    // signed pre-key only: every forced session refresh stays decryptable
    keys.setOne(auth::KeyType::PreKey, "1", auth::encodeKeyPair(crypto::generateKeyPair()));
  }
  std::vector<BinaryNode> bundle() const {
    auto be = [](uint32_t v, size_t n) { return binary::encodeBigEndian(v, n); };
    return {
        binary::node("registration", {}, be(creds.registrationId, 4)),
        binary::node("type", {}, Bytes{5}),
        binary::node("identity", {}, creds.signedIdentityKey.pub),
        binary::node("skey", {},
                     std::vector<BinaryNode>{binary::node("id", {}, be(creds.signedPreKey.keyId, 3)),
                                             binary::node("value", {}, creds.signedPreKey.keyPair.pub),
                                             binary::node("signature", {}, creds.signedPreKey.signature)}),
    };
  }
  // Decrypts this peer's <to> entry of an outgoing <message>.
  proto::Message open(const BinaryNode& stanza, const std::string& myJid, const std::string& fromJid) {
    const BinaryNode* parts = binary::getChild(stanza, "participants");
    EXPECT_TRUE(parts);
    if (!parts) return {};
    for (const BinaryNode* to : binary::getChildren(*parts, "to")) {
      if (binary::attrOr(*to, "jid") != myJid) continue;
      const BinaryNode* enc = binary::getChild(*to, "enc");
      return decode(repo.decryptMessage(fromJid, binary::attrOr(*enc, "type"), std::get<Bytes>(enc->content)).value());
    }
    ADD_FAILURE() << "no <to jid=" << myJid << "> in " << binary::toString(stanza);
    return {};
  }
  static proto::Message decode(const Bytes& padded) {
    const Bytes plain = utils::unpadRandomMax16(padded);
    proto::Message m;
    EXPECT_TRUE(m.ParseFromArray(plain.data(), static_cast<int>(plain.size())));
    return m;
  }
};

inline BinaryNode encNode(const std::string& type, const Bytes& ct) {
  return BinaryNode{"enc", {{"v", "2"}, {"type", type}}, ct};
}

inline bool isAckFor(const BinaryNode& n, const std::string& cls, const std::string& id) {
  return n.tag == "ack" && binary::attrOr(n, "class") == cls && binary::attrOr(n, "id") == id;
}

}  // namespace wa_test

using namespace wa_test;  // NOLINT(google-build-using-namespace)
