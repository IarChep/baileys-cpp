// Live interop: C++ talks to tests/interop/peer.mjs, a peer running the
// reference JS stack Baileys uses (libsignal-node + Baileys' group cipher).
// Covers both session directions, ratchet steps, out-of-order delivery,
// sender keys both ways, and records serialized by one side and parsed by the
// other. Skipped when Node or tests/interop/node_modules is missing
// (setup: cd tests/interop && npm ci).
#include <gtest/gtest.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <filesystem>

#include "json.h"
#include "signal/errors.h"
#include "signal_test_store.h"

using namespace wa;
using namespace wa::signal;
using namespace wa::signal::test;

namespace {

bool haveNode() { return std::system("node --version > /dev/null 2>&1") == 0; }

// JSON-lines child process (stdin/stdout pipes).
class JsPeer {
 public:
  JsPeer() {
    int in[2], out[2];
    if (pipe(in) != 0 || pipe(out) != 0) throw std::runtime_error("pipe failed");
    pid_ = fork();
    if (pid_ == 0) {
      dup2(in[0], STDIN_FILENO);
      dup2(out[1], STDOUT_FILENO);
      close(in[1]);
      close(out[0]);
      const std::string script = WA_INTEROP_DIR "/peer.mjs";
      execlp("node", "node", script.c_str(), static_cast<char*>(nullptr));
      _exit(127);
    }
    close(in[0]);
    close(out[1]);
    to_ = fdopen(in[1], "w");
    from_ = fdopen(out[0], "r");
  }
  ~JsPeer() {
    fclose(to_);
    fclose(from_);
    int status;
    waitpid(pid_, &status, 0);
  }

  // Sends {"cmd": cmd, ...fields}; returns the response text (throws on ok=false).
  struct Response {
    json::Doc doc;
    std::string str(const char* k) const { return json::getString(json::require(doc.root(), k).value()).value(); }
    Bytes bytes(const char* k) const { return base64Decode(str(k)); }
    int64_t num(const char* k) const { return json::getInt(json::require(doc.root(), k).value()).value(); }
  };
  Response call(const std::string& cmd, std::initializer_list<std::pair<const char*, std::string>> strings = {},
                std::initializer_list<std::pair<const char*, int64_t>> ints = {}, const char* rawKey = nullptr,
                const std::string& rawJson = "") {
    std::string line = "{\"cmd\":\"" + cmd + "\"";
    json::Writer w;
    for (auto& [k, v] : strings) line += ",\"" + std::string(k) + "\":" + w.write(w.str(v));
    for (auto& [k, v] : ints) line += ",\"" + std::string(k) + "\":" + std::to_string(v);
    if (rawKey) line += ",\"" + std::string(rawKey) + "\":" + rawJson;
    line += "}\n";
    fputs(line.c_str(), to_);
    fflush(to_);
    std::string reply;
    char buf[65536];
    while (fgets(buf, sizeof(buf), from_)) {
      reply += buf;
      if (!reply.empty() && reply.back() == '\n') break;
    }
    if (reply.empty()) throw std::runtime_error("peer exited");
    Response r{json::Doc::parse(reply).value()};
    if (!json::getBool(json::require(r.doc.root(), "ok").value()).value()) throw std::runtime_error("peer error: " + r.str("error"));
    return r;
  }

 private:
  pid_t pid_;
  FILE* to_;
  FILE* from_;
};

class SignalInterop : public ::testing::Test {
 protected:
  void SetUp() override {
    if (!haveNode() || !std::filesystem::exists(WA_INTEROP_DIR "/node_modules/libsignal"))
      GTEST_SKIP() << "node or tests/interop/node_modules missing (cd tests/interop && npm ci)";
  }
};

// C++ -> JS message
void sendToJs(JsPeer& js, SessionCipher& cpp, const std::string& jsSideAddr, const std::string& text) {
  EncryptResult r = cpp.encrypt(b(text)).value();
  auto res = js.call("decrypt", {{"addr", jsSideAddr}, {"body", base64Encode(r.body)}}, {{"type", r.type}});
  EXPECT_EQ(res.bytes("plaintext"), b(text));
}

struct JsMsg {
  int type;
  Bytes body;
  std::string text;
};

JsMsg jsEncrypt(JsPeer& js, const std::string& jsSideAddr, const std::string& text) {
  auto res = js.call("encrypt", {{"addr", jsSideAddr}, {"plaintext", base64Encode(b(text))}});
  return JsMsg{static_cast<int>(res.num("type")), res.bytes("body"), text};
}

Bytes cppDecrypt(SessionCipher& c, const JsMsg& m) {
  return m.type == 3 ? c.decryptPreKeyWhisperMessage(m.body).value() : c.decryptWhisperMessage(m.body).value();
}

// Hands our stored record to libsignal-node and takes back what it writes.
void roundtripSessionThroughJs(JsPeer& js, MemoryStore& store, const std::string& addr) {
  auto res = js.call("roundtripSession", {{"json", store.sessions.at(addr)}});
  store.sessions[addr] = res.str("json");
}

// Alternating bursts; each burst is delivered rotated (out of order).
void converse(JsPeer& js, MemoryStore& cppStore, SessionCipher& cpp, const std::string& cppAddrOfJs,
              const std::string& jsAddrOfCpp) {
  for (int round = 0; round < 12; ++round) {
    std::vector<JsMsg> burst;
    for (int i = 0; i <= round % 4; ++i)
      burst.push_back(jsEncrypt(js, jsAddrOfCpp, "js r" + std::to_string(round) + " m" + std::to_string(i)));
    for (size_t k = 0; k < burst.size(); ++k) {
      const JsMsg& m = burst[(k + round) % burst.size()];
      EXPECT_EQ(cppDecrypt(cpp, m), b(m.text));
    }
    for (int i = 0; i <= round % 2; ++i)
      sendToJs(js, cpp, jsAddrOfCpp, "cpp r" + std::to_string(round) + " m" + std::to_string(i));
    if (round % 4 == 3) roundtripSessionThroughJs(js, cppStore, cppAddrOfJs);
  }
}

}  // namespace

TEST_F(SignalInterop, CppInitiatesSessionWithJs) {
  JsPeer js;
  MemoryStore cpp = MemoryStore::fresh();
  const std::string jsAddr = "js.4", cppAddr = "cpp.9";  // how each side names the other

  auto bundleRes = js.call("bundle");
  yyjson_val* r = bundleRes.doc.root();
  PreKeyBundle bundle;
  bundle.registrationId = static_cast<uint32_t>(json::getInt(json::require(r, "registrationId").value()).value());
  bundle.identityKey = base64Decode(json::getString(json::require(r, "identityKey").value()).value());
  yyjson_val* spk = json::require(r, "signedPreKey").value();
  bundle.signedPreKey = {static_cast<uint32_t>(json::getInt(json::require(spk, "keyId").value()).value()),
                         base64Decode(json::getString(json::require(spk, "publicKey").value()).value()),
                         base64Decode(json::getString(json::require(spk, "signature").value()).value())};
  yyjson_val* pk = json::require(r, "preKey").value();
  bundle.preKey = PreKeyBundle::OneTimePreKey{static_cast<uint32_t>(json::getInt(json::require(pk, "keyId").value()).value()),
                                              base64Decode(json::getString(json::require(pk, "publicKey").value()).value())};

  SessionBuilder(cpp, ProtocolAddress::from(jsAddr).value()).initOutgoing(bundle).value();
  SessionCipher c(cpp, ProtocolAddress::from(jsAddr).value());
  // Three PreKey messages from C++, delivered to JS out of order.
  std::vector<EncryptResult> first;
  for (int i = 0; i < 3; ++i) first.push_back(c.encrypt(b("hello js " + std::to_string(i))).value());
  for (int i : {2, 0, 1}) {
    EXPECT_EQ(first[i].type, 3);
    auto res = js.call("decrypt", {{"addr", cppAddr}, {"body", base64Encode(first[i].body)}}, {{"type", 3}});
    EXPECT_EQ(res.bytes("plaintext"), b("hello js " + std::to_string(i)));
  }
  converse(js, cpp, c, jsAddr, cppAddr);
}

TEST_F(SignalInterop, JsInitiatesSessionWithCpp) {
  JsPeer js;
  MemoryStore cpp = MemoryStore::fresh();
  const std::string jsAddr = "js.2", cppAddr = "cpp.5";
  PreKeyBundle bundle = cpp.bundle();

  std::string bundleJson;
  {
    json::Writer w;
    yyjson_mut_val* o = w.object();
    w.set(o, "registrationId", w.integer(bundle.registrationId));
    w.set(o, "identityKey", w.str(base64Encode(bundle.identityKey)));
    yyjson_mut_val* spk = w.object();
    w.set(spk, "keyId", w.integer(bundle.signedPreKey.keyId));
    w.set(spk, "publicKey", w.str(base64Encode(bundle.signedPreKey.publicKey)));
    w.set(spk, "signature", w.str(base64Encode(bundle.signedPreKey.signature)));
    w.set(o, "signedPreKey", spk);
    yyjson_mut_val* pk = w.object();
    w.set(pk, "keyId", w.integer(bundle.preKey->keyId));
    w.set(pk, "publicKey", w.str(base64Encode(bundle.preKey->publicKey)));
    w.set(o, "preKey", pk);
    bundleJson = w.write(o);
  }
  js.call("initOutgoing", {{"addr", cppAddr}}, {}, "bundle", bundleJson);

  SessionCipher c(cpp, ProtocolAddress::from(jsAddr).value());
  JsMsg m0 = jsEncrypt(js, cppAddr, "hello cpp 0"), m1 = jsEncrypt(js, cppAddr, "hello cpp 1");
  EXPECT_EQ(m0.type, 3);
  EXPECT_EQ(cppDecrypt(c, m1), b("hello cpp 1"));
  EXPECT_EQ(cppDecrypt(c, m0), b("hello cpp 0"));
  EXPECT_TRUE(cpp.preKeys.empty());
  converse(js, cpp, c, jsAddr, cppAddr);
}

TEST_F(SignalInterop, SenderKeysBothWays) {
  JsPeer js;
  MemoryStore cpp = MemoryStore::fresh();
  const std::string group = "120363999@g.us";

  // C++ is the sender, JS receives.
  const SenderKeyName cppName{group, ProtocolAddress("cpp", 3)};
  SenderKeyDistributionMessage skdm = GroupSessionBuilder(cpp).create(cppName).value();
  js.call("groupProcess", {{"group", group}, {"sender", "cpp.3"}, {"skdm", base64Encode(skdm.serialize())}});
  GroupCipher mine(cpp, cppName);
  for (int i = 0; i < 8; ++i) {
    const std::string text = "from cpp " + std::to_string(i);
    auto res = js.call("groupDecrypt",
                       {{"group", group}, {"sender", "cpp.3"}, {"ciphertext", base64Encode(mine.encrypt(b(text)).value())}});
    EXPECT_EQ(res.bytes("plaintext"), b(text));
    if (i == 3) {  // let libsignal/Baileys rewrite our stored record, keep going with it
      auto rt = js.call("roundtripSenderKey", {{"json", cpp.senderKeys.at(cppName.serialize())}});
      cpp.senderKeys[cppName.serialize()] = rt.str("json");
    }
  }

  // JS is the sender, C++ receives (out of order).
  const SenderKeyName jsName{group, ProtocolAddress("js", 1)};
  auto created = js.call("groupCreate", {{"group", group}, {"sender", "js.1"}});
  GroupSessionBuilder(cpp).process(jsName, SenderKeyDistributionMessage::parse(created.bytes("skdm")).value()).value();
  std::vector<Bytes> cts;
  for (int i = 0; i < 6; ++i)
    cts.push_back(
        js.call("groupEncrypt",
                {{"group", group}, {"sender", "js.1"}, {"plaintext", base64Encode(b("from js " + std::to_string(i)))}})
            .bytes("ciphertext"));
  GroupCipher theirs(cpp, jsName);
  for (int i : {4, 0, 5, 2, 1, 3}) EXPECT_EQ(theirs.decrypt(cts[i]).value(), b("from js " + std::to_string(i)));
}
