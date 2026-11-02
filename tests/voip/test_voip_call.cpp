// voip::CallClient against the fake WhatsApp server: the signaling of a 1:1 call
// (offer, preaccept, accept on mute_v2, relay from the call ack, re-keying,
// terminate) with a fake media seam. Shapes follow meowcaller engine.go and
// whatsapp-rust facade.rs (see src/voip/call.h).
#include <gtest/gtest.h>
#include "fake_wa_server.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "binary/jid.h"
#include "voip/call.h"

namespace {

using binary::node;
using Kids = std::vector<BinaryNode>;

const std::string kPeerPn = "15550009999@s.whatsapp.net";
const std::string kPeerLid = "88880009999@lid";
const std::string kPeerLid7 = "88880009999:7@lid";
const std::string kCallerLid = "77770007777@lid";
const std::string kSelfLid = "123456789:12@lid";  // our LID with this device

Bytes blob(std::span<const uint8_t> b) { return Bytes(b.begin(), b.end()); }

const BinaryNode& actionOf(const BinaryNode& call) { return binary::getAllChildren(call).at(0); }

std::vector<std::string> childTags(const BinaryNode& n) {
  std::vector<std::string> tags;
  for (const auto& c : binary::getAllChildren(n)) tags.push_back(c.tag);
  return tags;
}

Bytes contentOf(const BinaryNode* n) {
  if (!n) return {};
  if (const auto* b = std::get_if<Bytes>(&n->content)) return *b;
  return {};
}

// Records what the media seam was asked to do.
struct MediaLog {
  std::mutex m;
  std::condition_variable cv;
  std::vector<voip::MediaParams> started;
  std::vector<std::string> rekeys;
  int stopped = 0;

  struct Media : voip::CallMedia {
    MediaLog* log;
    explicit Media(MediaLog* l) : log(l) {}
    ~Media() override {
      std::lock_guard<std::mutex> lk(log->m);
      ++log->stopped;
      log->cv.notify_all();
    }
    void rekeyPeer(const std::string& peerLid) override {
      std::lock_guard<std::mutex> lk(log->m);
      log->rekeys.push_back(peerLid);
      log->cv.notify_all();
    }
  };
  voip::MediaStarter starter() {
    return [this](voip::MediaParams p) -> std::unique_ptr<voip::CallMedia> {
      std::lock_guard<std::mutex> lk(m);
      started.push_back(std::move(p));
      cv.notify_all();
      return std::make_unique<Media>(this);
    };
  }
  template <class Pred>
  bool waitFor(Pred p, std::chrono::milliseconds t = kWait) {
    std::unique_lock<std::mutex> lk(m);
    return cv.wait_for(lk, t, p);
  }
};

// Incoming calls and the callbacks they fired.
struct Inbox {
  std::mutex m;
  std::condition_variable cv;
  std::vector<std::shared_ptr<voip::Call>> calls;
  std::vector<std::string> ends;
  std::vector<bool> peerMutes;

  void add(std::shared_ptr<voip::Call> c) {
    c->setOnEnd([this](const std::string& r) { push(ends, r); });
    c->setOnPeerMute([this](bool muted) { push(peerMutes, muted); });
    push(calls, std::move(c));
  }
  template <class T>
  void push(std::vector<T>& v, T x) {
    std::lock_guard<std::mutex> lk(m);
    v.push_back(std::move(x));
    cv.notify_all();
  }
  template <class Pred>
  bool waitFor(Pred p, std::chrono::milliseconds t = kWait) {
    std::unique_lock<std::mutex> lk(m);
    return cv.wait_for(lk, t, p);
  }
};

struct OfferOpts {
  std::optional<Bytes> capability = blob(voip::kCapabilityOffer);
  bool relay = true;
  bool ended = false;
  std::string creator = kCallerLid;
  bool video = false;
};

class VoipCall : public ::testing::Test {
 protected:
  FakeWaServer server{Scenario::Normal};
  BundlePeer peer, peer7;  // the callee's phone and its companion device 7
  Peer caller;             // calls us
  MediaLog media;
  Inbox inbox;
  MessageEvents events;
  std::filesystem::path folder;
  std::unique_ptr<auth::MultiFileAuthState> auth;
  std::unique_ptr<socket::WASocketFull> sock;
  std::unique_ptr<voip::CallClient> client;

  void start(voip::CallClientOptions opts = {}) {
    folder = tempDir(
        ("wa_voip_call_" + std::string(::testing::UnitTest::GetInstance()->current_test_info()->name())).c_str());
    {
      auth::MultiFileAuthState pairingAuth(folder);
      runPairing(server, pairingAuth);
    }
    {
      std::lock_guard<std::mutex> lk(server.mtx_);
      server.usyncDevices[kPeerPn] = {0};
      server.usyncLids[kPeerPn] = kPeerLid;
      server.usyncDevices[kPeerLid] = {0};
      server.keyBundles[kPeerLid] = peer.bundle();
      server.keyBundles[kPeerLid7] = peer7.bundle();
    }
    auth = std::make_unique<auth::MultiFileAuthState>(folder);
    sock = socket::makeWASocket(noHistoryConfig(server), auth->state());
    sock->ev.on<socket::CredsUpdate>([this](const socket::CredsUpdate&) { auth->saveCreds(); });
    if (!opts.startMedia) opts.startMedia = media.starter();
    client = std::make_unique<voip::CallClient>(*sock, opts);
    client->setOnIncomingCall([this](std::shared_ptr<voip::Call> c) { inbox.add(std::move(c)); });
    events.attach(*sock);
    sock->connect();
    ASSERT_TRUE(events.waitFor([&] { return events.open; })) << "never reached open";
    std::lock_guard<std::mutex> lk(server.mtx_);
    ASSERT_TRUE(server.clientBundle.has_value());
    caller.repo.injectE2ESession(FakeWaServer::kJid, *server.clientBundle);
  }

  void TearDown() override {
    client.reset();
    sock.reset();
    if (!folder.empty()) std::filesystem::remove_all(folder);
  }

  std::optional<BinaryNode> sent(const std::string& action, const std::string& callId, std::chrono::seconds t = kWait) {
    return server.waitForNode(
        [&](const BinaryNode& n) {
          if (n.tag != "call") return false;
          const auto& kids = binary::getAllChildren(n);
          return !kids.empty() && kids[0].tag == action && binary::attrOr(kids[0], "call-id") == callId;
        },
        t);
  }

  static BinaryNode relayNode(const std::string& callId, const std::string& elected = "") {
    Kids kids{
        node("key", {}, toBytes("relay-key")), node("token", {{"id", "0"}}, toBytes("token-0")),
        node("te2",
             {{"relay_id", "1"}, {"relay_name", "fna1"}, {"token_id", "0"}, {"auth_token_id", "0"}, {"is_fna", "1"}},
             Bytes{10, 0, 0, 1, 0x0d, 0x96}),
        node("te2", {{"relay_id", "2"}, {"relay_name", "out1"}, {"token_id", "0"}, {"auth_token_id", "5"}},
             Bytes{10, 0, 0, 2, 0x0d, 0x96})};
    std::map<std::string, std::string> attrs{{"call-id", callId}};
    if (!elected.empty()) {
      attrs["peer_pid"] = "2";
      kids.push_back(node("participant", {{"pid", "2"}, {"jid", elected}}));
    }
    return node("relay", std::move(attrs), std::move(kids));
  }

  // An <offer> from `caller`, its call key encrypted to us.
  BinaryNode incomingOffer(const std::string& callId, const Bytes& callKey, const OfferOpts& o) {
    proto::Message m;
    m.mutable_call()->set_callkey(toStr(callKey));
    const auto enc = caller.repo.encryptMessage(FakeWaServer::kJid, caller.encode(m));
    Kids kids{node("audio", {{"enc", "opus"}, {"rate", "16000"}})};
    if (o.video) kids.push_back(node("video", {{"enc", "h.264"}, {"dec", "H264"}}));
    kids.push_back(node("net", {{"medium", "3"}}));
    if (o.capability) kids.push_back(node("capability", {{"ver", "1"}}, *o.capability));
    kids.push_back(node("enc", {{"v", "2"}, {"type", enc.type}, {"count", "0"}}, enc.ciphertext));
    kids.push_back(node("encopt", {{"keygen", "2"}}));
    if (o.relay) kids.push_back(relayNode(callId));
    std::map<std::string, std::string> attrs{{"call-id", callId}, {"call-creator", o.creator}};
    if (o.ended) attrs["is_call_ended"] = "1";
    return node("call", {{"from", kCallerLid}, {"id", "OFFER-" + callId}, {"t", "1700000200"}},
                Kids{node("offer", std::move(attrs), std::move(kids))});
  }
  BinaryNode fromPeer(const std::string& from, const std::string& id, BinaryNode action) {
    return node("call", {{"from", from}, {"id", id}, {"t", "1700000201"}}, Kids{std::move(action)});
  }
  BinaryNode muteV2(const std::string& callId, bool muted) {
    return fromPeer(
        kCallerLid, "MUTE-" + callId,
        node("mute_v2", {{"call-id", callId}, {"call-creator", kCallerLid}, {"mute-state", muted ? "1" : "0"}}));
  }

  // An incoming call delivered and surfaced through onIncomingCall.
  std::shared_ptr<voip::Call> ring(const std::string& callId, const Bytes& callKey = Bytes(32, 0x5a),
                                   const OfferOpts& o = {}) {
    const size_t before = [&] {
      std::lock_guard<std::mutex> lk(inbox.m);
      return inbox.calls.size();
    }();
    server.deliver(incomingOffer(callId, callKey, o));
    EXPECT_TRUE(inbox.waitFor([&] { return inbox.calls.size() > before; })) << "no incoming call";
    std::lock_guard<std::mutex> lk(inbox.m);
    return inbox.calls.size() > before ? inbox.calls.back() : nullptr;
  }

  // An outgoing call with its offer as the server saw it.
  std::pair<std::shared_ptr<voip::Call>, BinaryNode> dial() {
    auto call = client->call(kPeerPn);
    auto offer = sent("offer", call->id());
    EXPECT_TRUE(offer) << "no offer";
    return {call, offer ? *offer : BinaryNode{}};
  }
  void ackOffer(const BinaryNode& offer, const std::string& callId) {
    server.deliver(node("ack",
                        {{"class", "call"}, {"type", "offer"}, {"id", binary::attrOr(offer, "id")}, {"from", kPeerLid}},
                        Kids{relayNode(callId)}));
  }
};

TEST_F(VoipCall, OutgoingOfferShape) {
  start();
  {
    std::lock_guard<std::mutex> lk(server.mtx_);
    server.usyncDevices[kPeerLid] = {0, 7};
  }
  auto call = client->call(kPeerPn);
  ASSERT_TRUE(call);
  EXPECT_FALSE(call->incoming());
  EXPECT_EQ(call->peer(), kPeerLid);
  EXPECT_EQ(call->phase(), voip::CallPhase::Calling);
  EXPECT_EQ(call->id().size(), 32u);
  EXPECT_TRUE(std::all_of(call->id().begin(), call->id().end(), [](char c) {
    return std::isdigit(static_cast<unsigned char>(c)) || (c >= 'A' && c <= 'F');
  }));

  auto stanza = sent("offer", call->id());
  ASSERT_TRUE(stanza);
  EXPECT_EQ(binary::attrOr(*stanza, "to"), kPeerLid);
  EXPECT_FALSE(binary::attrOr(*stanza, "id").empty());
  const BinaryNode& offer = actionOf(*stanza);
  EXPECT_EQ(binary::attrOr(offer, "call-creator"), kSelfLid);
  EXPECT_EQ(childTags(offer), (std::vector<std::string>{"audio", "audio", "net", "capability", "destination", "encopt",
                                                        "device-identity"}));  // fresh sessions: pkmsg
  EXPECT_EQ(contentOf(binary::getChild(offer, "capability")), blob(voip::kCapabilityOffer));
  std::vector<std::string> devices;
  for (const BinaryNode* to : binary::getChildren(*binary::getChild(offer, "destination"), "to")) {
    devices.push_back(binary::attrOr(*to, "jid"));
    const BinaryNode* enc = binary::getChild(*to, "enc");
    ASSERT_TRUE(enc);
    EXPECT_EQ(binary::attrOr(*enc, "type"), "pkmsg");
    EXPECT_EQ(binary::attrOr(*enc, "count"), "0");
  }
  EXPECT_EQ(devices, (std::vector<std::string>{kPeerLid, kPeerLid7}));
}

TEST_F(VoipCall, IncomingPreacceptsImmediately) {
  start();
  auto call = ring("CALLA");
  ASSERT_TRUE(call);
  EXPECT_TRUE(call->incoming());
  EXPECT_EQ(call->peer(), kCallerLid);
  EXPECT_EQ(call->phase(), voip::CallPhase::Ringing);
  auto pre = sent("preaccept", "CALLA");
  ASSERT_TRUE(pre);
  EXPECT_EQ(binary::attrOr(*pre, "to"), kCallerLid);
  EXPECT_FALSE(binary::attrOr(*pre, "id").empty());
  const BinaryNode& p = actionOf(*pre);
  EXPECT_EQ(binary::attrOr(p, "call-creator"), kCallerLid);
  EXPECT_EQ(childTags(p), (std::vector<std::string>{"audio", "encopt", "capability"}));
  EXPECT_EQ(binary::attrOr(*binary::getChild(p, "audio"), "rate"), "16000");
  EXPECT_EQ(contentOf(binary::getChild(p, "capability")), blob(voip::kCapabilityPreaccept));
  EXPECT_FALSE(sent("accept", "CALLA", 1s)) << "accept before answer()";
  // a relay arriving while it rings does not start media either
  server.deliver(
      fromPeer(kCallerLid, "TR-1",
               node("transport", {{"call-id", "CALLA"}, {"call-creator", kCallerLid}}, Kids{relayNode("CALLA")})));
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "call", "TR-1"); }));
  std::lock_guard<std::mutex> lk(media.m);
  EXPECT_TRUE(media.started.empty()) << "media before answer()";
}

TEST_F(VoipCall, AcceptWaitsForMuteV2) {
  voip::CallClientOptions opts;
  opts.acceptFallback = 60s;
  start(opts);
  auto call = ring("CALLB");
  ASSERT_TRUE(call);
  call->answer();
  EXPECT_EQ(call->phase(), voip::CallPhase::Connecting);
  EXPECT_FALSE(sent("accept", "CALLB", 1s)) << "accept before the caller's mute_v2";
  server.deliver(muteV2("CALLB", true));
  auto acc = sent("accept", "CALLB");
  ASSERT_TRUE(acc);
  EXPECT_EQ(binary::attrOr(*acc, "to"), kCallerLid);
  const BinaryNode& a = actionOf(*acc);
  EXPECT_EQ(childTags(a), (std::vector<std::string>{"audio", "net", "encopt", "capability"}));
  EXPECT_EQ(binary::attrOr(*binary::getChild(a, "net"), "medium"), "2");
  EXPECT_EQ(contentOf(binary::getChild(a, "capability")), blob(voip::kCapabilityOffer));
  EXPECT_TRUE(inbox.waitFor([&] { return !inbox.peerMutes.empty(); }));
  EXPECT_TRUE(inbox.peerMutes.front());
  // later mute_v2 are mute changes, not a second accept
  server.deliver(muteV2("CALLB", false));
  EXPECT_TRUE(inbox.waitFor([&] { return inbox.peerMutes.size() == 2; }));
  std::lock_guard<std::mutex> lk(server.mtx_);
  EXPECT_EQ(std::count_if(server.received.begin(), server.received.end(),
                          [](const BinaryNode& n) { return n.tag == "call" && actionOf(n).tag == "accept"; }),
            1);
}

TEST_F(VoipCall, AcceptFallbackWithoutMuteV2) {
  voip::CallClientOptions opts;
  opts.acceptFallback = 200ms;
  start(opts);
  auto call = ring("CALLC");
  ASSERT_TRUE(call);
  call->answer();
  EXPECT_TRUE(sent("accept", "CALLC", 5s)) << "the call hangs in Connecting without a mute_v2";
  EXPECT_EQ(call->phase(), voip::CallPhase::Connecting);
}

TEST_F(VoipCall, AcceptRightAwayWhenMuteV2CameBeforeAnswer) {
  voip::CallClientOptions opts;
  opts.acceptFallback = 60s;
  start(opts);
  auto call = ring("CALLD");
  ASSERT_TRUE(call);
  server.deliver(muteV2("CALLD", false));
  ASSERT_TRUE(inbox.waitFor([&] { return !inbox.peerMutes.empty(); }));
  call->answer();
  EXPECT_TRUE(sent("accept", "CALLD", 5s));
}

TEST_F(VoipCall, RelayFromCallAckStartsMedia) {
  start();
  auto [call, offer] = dial();
  ASSERT_TRUE(call);
  EXPECT_FALSE(media.waitFor([&] { return !media.started.empty(); }, 300ms)) << "media before the relay";
  ackOffer(offer, call->id());
  ASSERT_TRUE(media.waitFor([&] { return !media.started.empty(); }));
  std::lock_guard<std::mutex> lk(media.m);
  const voip::MediaParams& p = media.started.front();
  EXPECT_EQ(p.callId, call->id());
  EXPECT_EQ(p.callKey.size(), 32u);
  EXPECT_EQ(p.selfLid, kSelfLid);
  EXPECT_EQ(p.peerLid, kPeerLid);
  EXPECT_FALSE(p.inbound);
  EXPECT_EQ(p.relay.key, toBytes("relay-key"));
  EXPECT_EQ(p.relay.endpoints.size(), 2u);
  EXPECT_EQ(p.call.lock(), call);
}

TEST_F(VoipCall, RekeysReceiveOnAcceptFromOtherDevice) {
  start();
  auto [call, offer] = dial();
  ASSERT_TRUE(call);
  server.deliver(fromPeer(kPeerLid, "PRE-1",
                          node("preaccept", {{"call-id", call->id()}, {"call-creator", kSelfLid}},
                               Kids{node("capability", {{"ver", "1"}}, blob(voip::kCapabilityPreaccept))})));
  ackOffer(offer, call->id());
  ASSERT_TRUE(media.waitFor([&] { return !media.started.empty(); }));
  EXPECT_EQ(call->phase(), voip::CallPhase::Ringing);
  server.deliver(fromPeer(kPeerLid7, "ACC-1", node("accept", {{"call-id", call->id()}, {"call-creator", kSelfLid}})));
  ASSERT_TRUE(media.waitFor([&] { return !media.rekeys.empty(); }));
  // the generic ack goes out once the stanza was fully handled
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "call", "ACC-1"); }));
  {
    std::lock_guard<std::mutex> lk(media.m);
    EXPECT_EQ(media.rekeys, std::vector<std::string>{kPeerLid7});
  }
  EXPECT_EQ(call->phase(), voip::CallPhase::Connecting);
  call->hangup();
  auto term = sent("terminate", call->id());
  ASSERT_TRUE(term);
  EXPECT_EQ(binary::attrOr(*term, "to"), kPeerLid7);  // stanzas follow the answering device
  EXPECT_EQ(call->phase(), voip::CallPhase::Ended);
  EXPECT_TRUE(media.waitFor([&] { return media.stopped == 1; }));
}

TEST_F(VoipCall, EndedOfferIgnored) {
  start();
  OfferOpts o;
  o.ended = true;
  server.deliver(incomingOffer("CALLE", Bytes(32, 1), o));
  EXPECT_TRUE(server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "call", "OFFER-CALLE"); }));
  EXPECT_FALSE(sent("preaccept", "CALLE", 1s));
  std::lock_guard<std::mutex> lk(inbox.m);
  EXPECT_TRUE(inbox.calls.empty());
}

TEST_F(VoipCall, ServerErrorAckEndsCall) {
  start();
  auto [call, offer] = dial();
  ASSERT_TRUE(call);
  std::mutex m;
  std::condition_variable cv;
  std::vector<std::string> ends;
  call->setOnEnd([&](const std::string& r) {
    std::lock_guard<std::mutex> lk(m);
    ends.push_back(r);
    cv.notify_all();
  });
  server.deliver(node("ack", {{"class", "call"},
                              {"type", "offer"},
                              {"id", binary::attrOr(offer, "id")},
                              {"from", kPeerLid},
                              {"error", "439"}}));
  {
    std::unique_lock<std::mutex> lk(m);  // released before calling in again: our callback takes it
    ASSERT_TRUE(cv.wait_for(lk, kWait, [&] { return !ends.empty(); }));
    EXPECT_EQ(ends, std::vector<std::string>{"server:439"});
  }
  EXPECT_EQ(call->phase(), voip::CallPhase::Ended);
  // a late listener still learns how the call ended
  std::string late;
  call->setOnEnd([&](const std::string& r) { late = r; });
  EXPECT_EQ(late, "server:439");
}

TEST_F(VoipCall, VideoStanzaGetsTypedAck) {
  start();
  auto call = ring("CALLV");
  ASSERT_TRUE(call);
  server.deliver(fromPeer(kCallerLid, "VID-1",
                          node("video", {{"call-id", "CALLV"}, {"call-creator", kCallerLid}, {"state", "1"}})));
  auto ack = server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "call", "VID-1"); });
  ASSERT_TRUE(ack);
  EXPECT_EQ(binary::attrOr(*ack, "type"), "video");
  EXPECT_EQ(binary::attrOr(*ack, "to"), kCallerLid);
  // the next stanza's ack proves the worker is past VID-1: no second, untyped ack
  server.deliver(muteV2("CALLV", false));
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "call", "MUTE-CALLV"); }));
  std::lock_guard<std::mutex> lk(server.mtx_);
  EXPECT_EQ(std::count_if(server.received.begin(), server.received.end(),
                          [](const BinaryNode& n) { return isAckFor(n, "call", "VID-1"); }),
            1);
}

TEST_F(VoipCall, CallbacksNeverRunAfterDestruction) {
  start();
  auto first = ring("CALLX");
  auto second = ring("CALLY");
  ASSERT_TRUE(first && second);
  std::atomic<int> ends{0}, phases{0};
  first->setOnEnd([&](const std::string&) {
    ++ends;
    client.reset();  // from inside the worker's callback
  });
  second->setOnEnd([&](const std::string&) { ++ends; });
  second->setOnPhase([&](voip::CallPhase) { ++phases; });
  server.deliver(
      fromPeer(kCallerLid, "TERM-X", node("terminate", {{"call-id", "CALLX"}, {"call-creator", kCallerLid}})));
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "call", "TERM-X"); }));
  // the second call ended with the client, silently; a new offer finds no client
  EXPECT_EQ(second->phase(), voip::CallPhase::Ended);
  server.deliver(incomingOffer("CALLZ", Bytes(32, 2), {}));
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "call", "OFFER-CALLZ"); }));
  EXPECT_FALSE(sent("preaccept", "CALLZ", 1s));
  EXPECT_EQ(ends.load(), 1);
  EXPECT_EQ(phases.load(), 0);
  second->hangup();  // a handle outliving its client is inert
  std::lock_guard<std::mutex> lk(inbox.m);
  EXPECT_EQ(inbox.calls.size(), 2u);
}

TEST_F(VoipCall, OpusAcceptCarriesVoipSettings) {
  voip::CallClientOptions opts;
  opts.codecPolicy = voip::AudioCodecPolicy::OpusOnly;
  opts.acceptFallback = 60s;
  start(opts);
  auto call = ring("CALLO");
  ASSERT_TRUE(call);
  EXPECT_EQ(call->codec(), voip::AudioCodec::Opus);
  auto pre = sent("preaccept", "CALLO");
  ASSERT_TRUE(pre);
  EXPECT_EQ(contentOf(binary::getChild(actionOf(*pre), "capability")), blob(voip::kCapabilityOpusPreaccept));
  call->answer();
  server.deliver(muteV2("CALLO", false));
  auto acc = sent("accept", "CALLO");
  ASSERT_TRUE(acc);
  const BinaryNode& a = actionOf(*acc);
  EXPECT_EQ(childTags(a), (std::vector<std::string>{"audio", "net", "encopt", "capability", "voip_settings"}));
  EXPECT_EQ(contentOf(binary::getChild(a, "capability")), blob(voip::kCapabilityOpusOffer));
  const BinaryNode* vs = binary::getChild(a, "voip_settings");
  EXPECT_EQ(binary::attrOr(*vs, "uncompressed"), "1");
  EXPECT_EQ(contentOf(vs), toBytes(std::string(voip::kOpusAcceptVoipSettings)));

  auto out = client->call(kPeerPn);
  auto offer = sent("offer", out->id());
  ASSERT_TRUE(offer);
  EXPECT_EQ(contentOf(binary::getChild(actionOf(*offer), "capability")), blob(voip::kCapabilityOpusOffer));
}

TEST_F(VoipCall, PeerCapabilityClearSwitchesToOpus) {
  start();
  OfferOpts o;
  o.capability = blob(voip::kCapabilityOpusOffer);
  auto in = ring("CALLP", Bytes(32, 3), o);
  ASSERT_TRUE(in);
  EXPECT_EQ(in->codec(), voip::AudioCodec::Opus);
  auto pre = sent("preaccept", "CALLP");
  ASSERT_TRUE(pre);
  EXPECT_EQ(contentOf(binary::getChild(actionOf(*pre), "capability")), blob(voip::kCapabilityOpusPreaccept));

  // no <capability>: MLow stays
  OfferOpts silent;
  silent.capability.reset();
  auto quiet = ring("CALLQ", Bytes(32, 4), silent);
  ASSERT_TRUE(quiet);
  EXPECT_EQ(quiet->codec(), voip::AudioCodec::Mlow);

  // outgoing: the callee's preaccept clears the bit; an accept without one keeps that
  auto [out, offer] = dial();
  ASSERT_TRUE(out);
  EXPECT_EQ(out->codec(), voip::AudioCodec::Mlow);
  server.deliver(fromPeer(kPeerLid, "PRE-P",
                          node("preaccept", {{"call-id", out->id()}, {"call-creator", kSelfLid}},
                               Kids{node("capability", {{"ver", "1"}}, blob(voip::kCapabilityOpusPreaccept))})));
  server.deliver(fromPeer(kPeerLid, "ACC-P", node("accept", {{"call-id", out->id()}, {"call-creator", kSelfLid}})));
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "call", "ACC-P"); }));
  EXPECT_EQ(out->codec(), voip::AudioCodec::Opus);
  EXPECT_EQ(out->phase(), voip::CallPhase::Connecting);
}

TEST_F(VoipCall, TwoClientsDecryptCallKey) {
  start();
  // outgoing: the callee's phone opens our <enc> and finds the key media got
  auto [out, offer] = dial();
  ASSERT_TRUE(out);
  const BinaryNode* enc = binary::getChild(actionOf(offer), "enc");
  ASSERT_TRUE(enc);
  const proto::Message m = BundlePeer::decode(
      peer.repo.decryptMessage(kSelfLid, binary::attrOr(*enc, "type"), std::get<Bytes>(enc->content)));
  ASSERT_EQ(m.call().callkey().size(), 32u);
  ackOffer(offer, out->id());
  ASSERT_TRUE(media.waitFor([&] { return !media.started.empty(); }));
  {
    std::lock_guard<std::mutex> lk(media.m);
    EXPECT_EQ(media.started.back().callKey, toBytes(m.call().callkey()));
  }

  // incoming: we recover the caller's key; media starts on answer, on the FNA relay
  const Bytes key = crypto::randomBytes(32);
  auto in = ring("CALLK", key);
  ASSERT_TRUE(in);
  in->answer();
  ASSERT_TRUE(media.waitFor([&] { return media.started.size() == 2; }));
  std::lock_guard<std::mutex> lk(media.m);
  const voip::MediaParams& p = media.started.back();
  EXPECT_EQ(p.callKey, key);
  EXPECT_TRUE(p.inbound);
  EXPECT_EQ(p.peerLid, kCallerLid);
  EXPECT_EQ(p.selfLid, kSelfLid);
}

TEST_F(VoipCall, PeerRejectAndTerminateEndCalls) {
  start();
  auto [out, offer] = dial();
  ASSERT_TRUE(out);
  std::atomic<int> ended{0};
  std::string reason;
  out->setOnEnd([&](const std::string& r) {
    reason = r;
    ++ended;
  });
  server.deliver(fromPeer(kPeerLid, "REJ-1", node("reject", {{"call-id", out->id()}, {"call-creator", kSelfLid}})));
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "call", "REJ-1"); }));
  EXPECT_EQ(ended.load(), 1);
  EXPECT_EQ(reason, "rejected");

  auto in = ring("CALLR");
  ASSERT_TRUE(in);
  in->reject();
  auto rej = sent("reject", "CALLR");
  ASSERT_TRUE(rej);
  EXPECT_EQ(binary::attrOr(*rej, "to"), kCallerLid);
  EXPECT_EQ(in->phase(), voip::CallPhase::Ended);
  ASSERT_TRUE(inbox.waitFor([&] { return !inbox.ends.empty(); }));
  EXPECT_EQ(inbox.ends.back(), "rejected");
}

TEST_F(VoipCall, AnswersRelayLatencyProbes) {
  start();
  auto in = ring("CALLL");
  ASSERT_TRUE(in);
  server.deliver(fromPeer(
      kCallerLid, "RL-1",
      node("relaylatency", {{"call-id", "CALLL"}, {"call-creator", kCallerLid}},
           Kids{node("te", {{"latency", "33554469"}, {"relay_name", "gru1"}}, Bytes{10, 0, 0, 1, 0x0d, 0x96})})));
  auto rl = sent("relaylatency", "CALLL");
  ASSERT_TRUE(rl);
  EXPECT_EQ(binary::attrOr(*rl, "to"), kCallerLid);
  const BinaryNode* te = binary::getChild(actionOf(*rl), "te");
  ASSERT_TRUE(te);
  EXPECT_EQ(binary::attrOr(*te, "latency"), "33554469");
  EXPECT_EQ(binary::attrOr(*te, "relay_name"), "gru1");
  EXPECT_EQ(contentOf(te), (Bytes{10, 0, 0, 1, 0x0d, 0x96}));
}

TEST_F(VoipCall, SpoofedCreatorOfferDropped) {
  start();
  OfferOpts o;
  o.creator = "99990009999@lid";  // not the account whose session sent the key
  server.deliver(incomingOffer("CALLS", Bytes(32, 6), o));
  EXPECT_TRUE(server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "call", "OFFER-CALLS"); }));
  EXPECT_FALSE(sent("preaccept", "CALLS", 1s));
  std::lock_guard<std::mutex> lk(inbox.m);
  EXPECT_TRUE(inbox.calls.empty());
}

TEST_F(VoipCall, StrangersCannotSteerACall) {
  start();
  auto [call, offer] = dial();
  ASSERT_TRUE(call);
  const std::string stranger = "55550005555:3@lid";
  server.deliver(fromPeer(stranger, "ACC-S", node("accept", {{"call-id", call->id()}, {"call-creator", kSelfLid}})));
  server.deliver(
      fromPeer(stranger, "TERM-S", node("terminate", {{"call-id", call->id()}, {"call-creator", kSelfLid}})));
  // the relay may elect a device of the peer, not someone else's
  server.deliver(node("ack",
                      {{"class", "call"}, {"type", "offer"}, {"id", binary::attrOr(offer, "id")}, {"from", kPeerLid}},
                      Kids{relayNode(call->id(), stranger)}));
  ASSERT_TRUE(media.waitFor([&] { return !media.started.empty(); }));
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "call", "TERM-S"); }));
  EXPECT_EQ(call->phase(), voip::CallPhase::Calling);
  std::lock_guard<std::mutex> lk(media.m);
  EXPECT_EQ(media.started.front().peerLid, kPeerLid);
  EXPECT_TRUE(media.rekeys.empty());
}

TEST_F(VoipCall, RelayLatencyRepliesAreCapped) {
  start();
  auto in = ring("CALLM");
  ASSERT_TRUE(in);
  Kids probes;
  for (int i = 0; i < 50; ++i)
    probes.push_back(
        node("te", {{"latency", "33554469"}, {"relay_name", "r" + std::to_string(i)}}, Bytes{10, 0, 0, 1, 0x0d, 0x96}));
  server.deliver(
      fromPeer(kCallerLid, "RL-M",
               node("relaylatency", {{"call-id", "CALLM"}, {"call-creator", kCallerLid}}, std::move(probes))));
  ASSERT_TRUE(server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "call", "RL-M"); }));
  std::lock_guard<std::mutex> lk(server.mtx_);
  EXPECT_EQ(std::count_if(server.received.begin(), server.received.end(),
                          [](const BinaryNode& n) {
                            return n.tag == "call" && actionOf(n).tag == "relaylatency" &&
                                   binary::attrOr(actionOf(n), "call-id") == "CALLM";
                          }),
            4);
}

TEST_F(VoipCall, MediaReportsActiveAndRelayFailure) {
  start();
  auto [call, offer] = dial();
  ASSERT_TRUE(call);
  std::mutex m;
  std::condition_variable cv;
  std::vector<voip::CallPhase> phases;
  std::string reason;
  call->setOnPhase([&](voip::CallPhase p) {
    std::lock_guard<std::mutex> lk(m);
    phases.push_back(p);
    cv.notify_all();
  });
  call->setOnEnd([&](const std::string& r) {
    std::lock_guard<std::mutex> lk(m);
    reason = r;
    cv.notify_all();
  });
  ackOffer(offer, call->id());
  ASSERT_TRUE(media.waitFor([&] { return !media.started.empty(); }));
  voip::MediaParams p;
  {
    std::lock_guard<std::mutex> lk(media.m);
    p = media.started.front();
  }
  EXPECT_EQ(p.relayTimeout, 12s);
  std::thread([&] { p.onActive(); }).join();  // as the media thread would
  {
    std::unique_lock<std::mutex> lk(m);
    ASSERT_TRUE(cv.wait_for(lk, kWait, [&] { return !phases.empty(); }));
    EXPECT_EQ(phases.back(), voip::CallPhase::Active);
  }
  std::thread([&] { p.onEnded("relay_timeout"); }).join();
  {
    std::unique_lock<std::mutex> lk(m);
    ASSERT_TRUE(cv.wait_for(lk, kWait, [&] { return !reason.empty(); }));
    EXPECT_EQ(reason, "relay_timeout");
  }
  EXPECT_TRUE(sent("terminate", call->id())) << "the peer is told";
  EXPECT_TRUE(media.waitFor([&] { return media.stopped == 1; }));
}

TEST_F(VoipCall, OfferWithAPathForACallIdDropped) {
  start();
  server.deliver(incomingOffer("../../etc/x", Bytes(32, 8), {}));
  EXPECT_TRUE(server.waitForNode([](const BinaryNode& n) { return isAckFor(n, "call", "OFFER-../../etc/x"); }));
  EXPECT_FALSE(sent("preaccept", "../../etc/x", 1s));
  std::lock_guard<std::mutex> lk(inbox.m);
  EXPECT_TRUE(inbox.calls.empty());
}

// ---------------------------------------------------------------- video

namespace {
// Polls `pred` (atomics and server state nobody signals a condition variable for).
template <class Pred>
bool eventually(Pred pred, std::chrono::milliseconds t = 5s) {
  for (const auto end = std::chrono::steady_clock::now() + t; std::chrono::steady_clock::now() < end;
       std::this_thread::sleep_for(5ms))
    if (pred()) return true;
  return pred();
}
const Bytes kIdrAu{0, 0, 0, 1, 0x65, 0x88, 1, 2}, kDeltaAu{0, 0, 0, 1, 0x41, 0x9a, 1, 2};
}  // namespace

class VoipVideo : public VoipCall {
 protected:
  std::optional<BinaryNode> sentVideo(const std::string& callId, int state, std::chrono::seconds t = kWait) {
    return server.waitForNode(
        [&](const BinaryNode& n) {
          if (n.tag != "call" || binary::getAllChildren(n).empty()) return false;
          const BinaryNode& a = actionOf(n);
          return a.tag == "video" && binary::attrOr(a, "call-id") == callId &&
                 binary::attrOr(a, "state") == std::to_string(state);
        },
        t);
  }
  std::vector<int> videoStatesSent(const std::string& callId) {
    std::lock_guard<std::mutex> lk(server.mtx_);
    std::vector<int> out;
    for (const auto& n : server.received)
      if (n.tag == "call" && !binary::getAllChildren(n).empty() && actionOf(n).tag == "video" &&
          binary::attrOr(actionOf(n), "call-id") == callId)
        out.push_back(std::stoi(binary::attrOr(actionOf(n), "state")));
    return out;
  }
  void peerVideo(const std::string& from, const std::string& callId, int state, const std::string& id) {
    server.deliver(fromPeer(from, id,
                            node("video", {{"call-id", callId},
                                           {"call-creator", from},
                                           {"state", std::to_string(state)},
                                           {"device_orientation", "1"}})));
    ASSERT_TRUE(server.waitForNode([&](const BinaryNode& n) { return isAckFor(n, "call", id); }));
  }
  // An answered incoming audio call.
  std::shared_ptr<voip::Call> answered(const std::string& callId) {
    auto c = ring(callId);
    if (c) c->answer();
    return c;
  }
};

TEST_F(VoipVideo, VideoOfferShape) {
  start();
  auto call = client->call(kPeerPn, true);
  ASSERT_TRUE(call);
  EXPECT_TRUE(call->video());
  EXPECT_TRUE(call->sendingVideo());
  auto stanza = sent("offer", call->id());
  ASSERT_TRUE(stanza);
  const BinaryNode& offer = actionOf(*stanza);
  EXPECT_EQ(childTags(offer), (std::vector<std::string>{"audio", "audio", "video", "net", "capability", "enc", "encopt",
                                                        "device-identity"}));
  EXPECT_EQ(contentOf(binary::getChild(offer, "capability")), blob(voip::kCapabilityVideoOffer));
}

TEST_F(VoipVideo, AnswerVideoOffer) {
  voip::CallClientOptions opts;
  opts.acceptFallback = 60s;
  start(opts);
  OfferOpts o;
  o.video = true;
  auto call = ring("CALLVO", Bytes(32, 9), o);
  ASSERT_TRUE(call);
  EXPECT_TRUE(call->video());
  auto pre = sent("preaccept", "CALLVO");
  ASSERT_TRUE(pre);
  EXPECT_EQ(childTags(actionOf(*pre)), (std::vector<std::string>{"audio", "video", "encopt", "capability"}));
  EXPECT_EQ(contentOf(binary::getChild(actionOf(*pre), "capability")), blob(voip::kCapabilityOffer));
  call->answer();
  server.deliver(muteV2("CALLVO", false));
  auto acc = sent("accept", "CALLVO");
  ASSERT_TRUE(acc);
  EXPECT_EQ(childTags(actionOf(*acc)), (std::vector<std::string>{"audio", "video", "net", "encopt"}));
}

TEST_F(VoipVideo, UpgradeRequestedByUsAcceptedByPeer) {
  start();
  auto call = answered("CALLU1");
  ASSERT_TRUE(call);
  std::atomic<int> keyframeAsks{0};
  call->setOnKeyframeRequest([&] { ++keyframeAsks; });
  call->startVideo();
  auto req = sentVideo("CALLU1", voip::kVideoUpgradeRequestV2);
  ASSERT_TRUE(req);
  EXPECT_EQ(binary::attrOr(actionOf(*req), "dec"), "H264");
  EXPECT_FALSE(call->sendingVideo());
  call->sendVideo(kIdrAu, 66ms);
  EXPECT_FALSE(call->takeVideo()) << "nothing goes out before the peer accepts";
  peerVideo(kCallerLid, "CALLU1", voip::kVideoUpgradeAccept, "V-ACC");
  EXPECT_TRUE(sentVideo("CALLU1", voip::kVideoEnabled));
  EXPECT_TRUE(call->sendingVideo());
  call->sendVideo(kDeltaAu, 66ms);
  call->sendVideo(kIdrAu, 66ms);
  auto first = call->takeVideo();
  ASSERT_TRUE(first);
  EXPECT_TRUE(first->idr) << "the first frame after the acceptance is a keyframe";
  EXPECT_EQ(first->strideTicks, 5940u);
  EXPECT_FALSE(call->takeVideo());
  EXPECT_TRUE(eventually([&] { return keyframeAsks > 0; }));
}

TEST_F(VoipVideo, UpgradeRejectedByPeerStopsSending) {
  start();
  auto call = answered("CALLU2");
  ASSERT_TRUE(call);
  call->startVideo();
  ASSERT_TRUE(sentVideo("CALLU2", voip::kVideoUpgradeRequestV2));
  peerVideo(kCallerLid, "CALLU2", voip::kVideoUpgradeReject, "V-REJ");
  EXPECT_FALSE(call->sendingVideo());
  call->sendVideo(kIdrAu, 66ms);
  EXPECT_FALSE(call->takeVideo());
  call->startVideo();  // may ask again
  EXPECT_TRUE(eventually([&] { return videoStatesSent("CALLU2") == std::vector<int>{11, 11}; }));
}

TEST_F(VoipVideo, PeerUpgradeAutoAcceptedWithoutListener) {
  start();
  auto call = answered("CALLU3");
  ASSERT_TRUE(call);
  peerVideo(kCallerLid, "CALLU3", voip::kVideoUpgradeRequestV2, "V-UP");
  ASSERT_TRUE(sentVideo("CALLU3", voip::kVideoUpgradeAccept));
  EXPECT_EQ(videoStatesSent("CALLU3"), (std::vector<int>{6, 4}));  // not sending yet, then accept
  peerVideo(kCallerLid, "CALLU3", voip::kVideoEnabled, "V-ON");
  EXPECT_TRUE(call->receivingVideo());
  peerVideo(kCallerLid, "CALLU3", voip::kVideoStopped, "V-OFF");
  EXPECT_FALSE(call->receivingVideo());
}

TEST_F(VoipVideo, PeerUpgradeWaitsForApp) {
  start();
  auto call = answered("CALLU4");
  ASSERT_TRUE(call);
  std::mutex m;
  std::vector<voip::VideoState> states;
  call->setOnVideoState([&](const voip::VideoState& v) {
    std::lock_guard<std::mutex> lk(m);
    states.push_back(v);
  });
  peerVideo(kCallerLid, "CALLU4", voip::kVideoUpgradeRequestV2, "V-UP1");
  {
    std::lock_guard<std::mutex> lk(m);
    ASSERT_EQ(states.size(), 1u);
    EXPECT_TRUE(states[0].upgradeRequested);
    EXPECT_EQ(states[0].orientation, 1);
  }
  EXPECT_TRUE(videoStatesSent("CALLU4").empty());
  call->acceptVideo();
  EXPECT_TRUE(sentVideo("CALLU4", voip::kVideoUpgradeAccept));
  peerVideo(kCallerLid, "CALLU4", voip::kVideoUpgradeRequest, "V-UP2");
  call->rejectVideo();
  EXPECT_TRUE(sentVideo("CALLU4", voip::kVideoUpgradeReject));
  call->rejectVideo();  // nothing pending: nothing sent
  std::this_thread::sleep_for(100ms);
  EXPECT_EQ(videoStatesSent("CALLU4"), (std::vector<int>{6, 4, 5}));
}

TEST_F(VoipVideo, StopVideoAndOrientationOnAVideoCall) {
  start();
  auto call = client->call(kPeerPn, true);
  ASSERT_TRUE(call);
  call->setVideoOrientation(1);
  auto o = sentVideo(call->id(), voip::kVideoEnabled);
  ASSERT_TRUE(o);
  EXPECT_EQ(binary::attrOr(actionOf(*o), "device_orientation"), "1");
  call->stopVideo();
  EXPECT_TRUE(sentVideo(call->id(), voip::kVideoStopped));
  EXPECT_FALSE(call->sendingVideo());
  call->sendVideo(kIdrAu, 66ms);
  EXPECT_FALSE(call->takeVideo());
  call->startVideo();  // a video call re-enables, no upgrade request
  EXPECT_TRUE(eventually([&] { return videoStatesSent(call->id()) == std::vector<int>{1, 6, 1}; }));
  EXPECT_TRUE(call->sendingVideo());
}

TEST_F(VoipVideo, StrangerVideoStateIgnored) {
  start();
  auto call = answered("CALLU5");
  ASSERT_TRUE(call);
  peerVideo("55550005555@lid", "CALLU5", voip::kVideoUpgradeRequestV2, "V-STR");  // still acked
  peerVideo("55550005555@lid", "CALLU5", voip::kVideoEnabled, "V-STR2");
  EXPECT_TRUE(videoStatesSent("CALLU5").empty());
  EXPECT_FALSE(call->receivingVideo());
}

TEST_F(VoipVideo, VideoQueueOverflowRequiresKeyframe) {
  start();
  auto call = client->call(kPeerPn, true);
  ASSERT_TRUE(call);
  std::atomic<int> asks{0};
  call->setOnKeyframeRequest([&] { ++asks; });
  call->sendVideo(kIdrAu, 66ms);
  ASSERT_TRUE(call->takeVideo());
  for (int i = 0; i < 9; ++i) call->sendVideo(kDeltaAu, 66ms);  // one more than the queue holds
  EXPECT_TRUE(eventually([&] { return asks == 1; }));
  EXPECT_FALSE(call->takeVideo()) << "the stream is broken until a keyframe";
  call->sendVideo(kDeltaAu, 66ms);
  call->sendVideo(kIdrAu, 66ms);
  auto next = call->takeVideo();
  ASSERT_TRUE(next);
  EXPECT_TRUE(next->idr);
  call->requestKeyframe();  // a PLI from the peer
  EXPECT_TRUE(eventually([&] { return asks == 2; }));
  call->requestKeyframe();  // the same episode: asked already
  std::this_thread::sleep_for(200ms);
  EXPECT_EQ(asks.load(), 2);
}

TEST_F(VoipVideo, UnsolicitedAcceptDoesNotTurnOurVideoOn) {
  start();
  auto call = answered("CALLU6");
  ASSERT_TRUE(call);
  peerVideo(kCallerLid, "CALLU6", voip::kVideoUpgradeAccept, "V-ACC6");
  EXPECT_FALSE(call->sendingVideo());
  call->sendVideo(kIdrAu, 66ms);
  EXPECT_FALSE(call->takeVideo());
  std::this_thread::sleep_for(100ms);
  EXPECT_TRUE(videoStatesSent("CALLU6").empty());
}

}  // namespace
