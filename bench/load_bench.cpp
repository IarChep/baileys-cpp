// Load benchmark: the whole library (socket, Noise, WABinary, Signal, key
// store, message pipeline, events) against the fake WhatsApp server of the
// E2E tests over loopback. Ciphertexts are prepared before the clock starts,
// so the numbers are the client's work plus the fake server's framing.
//
//   load_bench recv       [--peers 100] [--msgs 50] [--store file|file-nosync|file-cached|file-nosync-cached|memory]
//   load_bench recv-group [--groups 10] [--senders 20] [--msgs 25] [--store ...]
//   load_bench send-group [--members 256] [--devices 2] [--msgs 20] [--store ...]
//   load_bench history    [--chats 500] [--msgs 20] [--store ...]
//
// Prints wall time, throughput and the CPU time of each thread (the client's
// are named wa-*; the fake server's are IXWebSocket's).
#include <dirent.h>
#include <unistd.h>
#include <zlib.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>

#include "fake_wa_server.h"
#if __has_include(<valgrind/callgrind.h>)
#include <valgrind/callgrind.h>
#else
#define CALLGRIND_START_INSTRUMENTATION
#define CALLGRIND_STOP_INSTRUMENTATION
#endif
#include "signal/session_record.h"
#include "utils/messages.h"

namespace {

using Clock = std::chrono::steady_clock;

struct Options {
  std::string scenario;
  int peers = 100, msgs = 50, groups = 10, senders = 20, members = 256, devices = 2, chats = 500;
  bool fileStore = true;
  bool fsync = true;
  bool cached = false;  // CacheableKeyStore in front (makeCacheableSignalKeyStore)
};

// CPU seconds per thread name, from /proc/self/task.
std::map<std::string, double> threadCpu() {
  std::map<std::string, double> out;
  const double tick = double(sysconf(_SC_CLK_TCK));
  DIR* d = opendir("/proc/self/task");
  if (!d) return out;
  while (dirent* e = readdir(d)) {
    if (e->d_name[0] == '.') continue;
    const std::string base = std::string("/proc/self/task/") + e->d_name;
    std::ifstream commF(base + "/comm"), statF(base + "/stat");
    std::string comm, stat;
    std::getline(commF, comm);
    std::getline(statF, stat);
    const size_t rp = stat.rfind(')');
    if (rp == std::string::npos) continue;
    std::istringstream rest(stat.substr(rp + 2));
    std::string field;
    long utime = 0, stime = 0;
    for (int i = 3; i <= 15 && rest >> field; ++i) {
      if (i == 14) utime = std::stol(field);
      if (i == 15) stime = std::stol(field);
    }
    out[comm] += double(utime + stime) / tick;
  }
  closedir(d);
  return out;
}

class Measure {
 public:
  // Under `valgrind --tool=callgrind --instr-atstart=no` only the measured
  // parts are profiled (those whose label contains $BENCH_PROFILE, if set).
  explicit Measure(std::string what) : what_(std::move(what)), cpu0_(threadCpu()), t0_(Clock::now()) {
    const char* only = std::getenv("BENCH_PROFILE");
    profiled_ = !only || what_.find(only) != std::string::npos;
    if (profiled_) CALLGRIND_START_INSTRUMENTATION;
  }
  void done(size_t items, const char* unit) {
    if (profiled_) CALLGRIND_STOP_INSTRUMENTATION;
    const double s = std::chrono::duration<double>(Clock::now() - t0_).count();
    std::printf("%-28s %8zu %-8s %8.3f s  %10.1f %s/s\n", what_.c_str(), items, unit, s, double(items) / s, unit);
    std::map<std::string, double> cpu = threadCpu();
    for (auto& [name, v] : cpu) {
      const double used = v - cpu0_[name];
      if (used >= 0.01) std::printf("    cpu %-16s %7.2f s\n", name.c_str(), used);
    }
  }

 private:
  std::string what_;
  bool profiled_ = true;
  std::map<std::string, double> cpu0_;
  Clock::time_point t0_;
};

// Pairs a fresh account, then connects the logged-in client.
struct Client {
  FakeWaServer server{Scenario::Normal};
  std::filesystem::path folder = tempDir("wa_load_bench");
  std::unique_ptr<auth::MultiFileAuthState> fileAuth;
  auth::AuthState memAuth;
  std::unique_ptr<socket::WASocketFull> sock;
  std::mutex m;
  std::condition_variable cv;
  size_t upserted = 0;
  std::vector<MessagingHistorySet> history;
  bool open = false;

  Client(const Options& o, auth::Config cfg) {
    {
      auth::MultiFileAuthState pairing(folder);
      runPairing(server, pairing);
    }
    fileAuth = std::make_unique<auth::MultiFileAuthState>(folder, auth::FileKeyStoreOptions{.fsync = o.fsync});
    auth::AuthState* state = &fileAuth->state();
    if (!o.fileStore) {
      memAuth.creds = fileAuth->state().creds;
      memAuth.keys = std::make_shared<auth::MemoryKeyStore>();
      state = &memAuth;
    }
    if (o.cached) state->keys = std::make_shared<auth::CacheableKeyStore>(state->keys);
    cfg.waWebSocketUrl = server.url();
    cfg.noiseCertRootKey = server.rootKey();
    sock = socket::makeWASocket(cfg, *state);
    if (o.fileStore) sock->ev.on<socket::CredsUpdate>([this](const socket::CredsUpdate&) { fileAuth->saveCreds(); });
    sock->ev.on<MessagesUpsert>([this](const MessagesUpsert& u) {
      std::lock_guard<std::mutex> lk(m);
      upserted += u.messages.size();
      cv.notify_all();
    });
    sock->ev.on<MessagingHistorySet>([this](const MessagingHistorySet& h) {
      std::lock_guard<std::mutex> lk(m);
      history.push_back(h);
      cv.notify_all();
    });
    sock->ev.on<socket::ConnectionUpdate>([this](const socket::ConnectionUpdate& u) {
      std::lock_guard<std::mutex> lk(m);
      if (u.connection == "open") open = true;
      cv.notify_all();
    });
    sock->connect();
    if (!waitFor([&] { return open && !server.clientBundles.empty(); }, 20s)) throw std::runtime_error("no open");
  }
  ~Client() {
    sock.reset();
    std::filesystem::remove_all(folder);
  }
  template <class Pred>
  bool waitFor(Pred p, std::chrono::seconds t = 300s) {
    std::unique_lock<std::mutex> lk(m);
    return cv.wait_for(lk, t, [&] {
      std::lock_guard<std::mutex> slk(server.mtx_);
      return p();
    });
  }
  size_t upserts() {
    std::lock_guard<std::mutex> lk(m);
    return upserted;
  }
  signal::PreKeyBundle bundle(size_t i) {
    std::lock_guard<std::mutex> lk(server.mtx_);
    return server.clientBundles.at(i);
  }
};

std::string pnJid(int n) { return "1555" + std::to_string(1000000 + n) + "@s.whatsapp.net"; }
std::string lidJid(int n) { return std::to_string(88880000000 + n) + "@lid"; }

// The server knows every contact's LID (as WhatsApp does): one USync per
// new contact, then the mapping is cached.
void registerLids(Client& c, int count) {
  std::lock_guard<std::mutex> lk(c.server.mtx_);
  for (int i = 0; i < count; ++i) c.server.usyncLids[pnJid(i)] = lidJid(i);
}

proto::Message text(const std::string& s) {
  proto::Message m;
  m.mutable_extendedtextmessage()->set_text(s);
  m.mutable_messagecontextinfo()->set_messagesecret(std::string(32, 'k'));
  return m;
}

// After the peer got any reply its session has no pending pre-key and it
// sends plain "msg" (the steady state of a chat).
void settleSession(Peer& p, const std::string& to) {
  const std::string addr = p.repo.jidToSignalAddress(to);
  auto rec = signal::SessionRecord::deserialize(*p.keys.getOne(auth::KeyType::Session, addr));
  rec.getOpenSession()->pendingPreKey.reset();
  p.keys.setOne(auth::KeyType::Session, addr, rec.serialize());
}

BinaryNode messageNode(const std::string& from, const std::string& id, std::vector<BinaryNode> encs,
                       const std::string& participant = "") {
  BinaryNode n{"message",
               {{"from", from}, {"id", id}, {"t", "1700000100"}, {"type", "text"}, {"notify", "Peer"}},
               std::move(encs)};
  if (!participant.empty()) n.attrs["participant"] = participant;
  return n;
}

void deliverAll(Client& c, const std::vector<BinaryNode>& nodes, size_t expectUpserts, const std::string& label) {
  const size_t base = c.upserts();
  Measure m(label);
  for (const BinaryNode& n : nodes) c.server.deliver(n);
  if (!c.waitFor([&] { return c.upserted >= base + expectUpserts; }))
    throw std::runtime_error(label + ": timed out at " + std::to_string(c.upserts() - base));
  m.done(expectUpserts, "msgs");
  if (std::getenv("BENCH_STANZAS")) {  // what the client sent back meanwhile
    std::map<std::string, int> tags;
    std::lock_guard<std::mutex> lk(c.server.mtx_);
    for (const BinaryNode& n : c.server.received) {
      std::string k = n.tag;
      for (const char* a : {"type", "xmlns", "class"})
        if (auto v = binary::attr(n, a)) k += std::string(" ") + a + "=" + *v;
      ++tags[k];
    }
    c.server.received.clear();
    for (const auto& [k, v] : tags) std::printf("    sent %6d  %s\n", v, k.c_str());
  }
}

void recv(const Options& o) {
  Client c(o, auth::Config{});
  registerLids(c, o.peers);
  std::vector<std::unique_ptr<Peer>> peers;
  for (int i = 0; i < o.peers; ++i) {
    peers.push_back(std::make_unique<Peer>());
    peers.back()->repo.injectE2ESession(FakeWaServer::kJid, c.bundle(size_t(i)));
  }
  std::vector<BinaryNode> first, rest;
  for (int i = 0; i < o.peers; ++i) {
    auto enc = peers[i]->repo.encryptMessage(FakeWaServer::kJid, peers[i]->encode(text("hello")));
    first.push_back(messageNode(pnJid(i), "P" + std::to_string(i), {encNode(enc.type, enc.ciphertext)}));
    settleSession(*peers[i], FakeWaServer::kJid);
  }
  for (int k = 1; k < o.msgs; ++k)
    for (int i = 0; i < o.peers; ++i) {
      auto enc = peers[i]->repo.encryptMessage(FakeWaServer::kJid,
                                               peers[i]->encode(text("message number " + std::to_string(k))));
      rest.push_back(messageNode(pnJid(i), "M" + std::to_string(i) + "_" + std::to_string(k),
                                 {encNode(enc.type, enc.ciphertext)}));
    }
  deliverAll(c, first, first.size(), "1:1 first (pkmsg)");
  deliverAll(c, rest, rest.size(), "1:1 established (msg)");
}

void recvGroup(const Options& o) {
  Client c(o, auth::Config{});
  registerLids(c, o.groups * o.senders);
  std::vector<BinaryNode> first, rest;
  std::vector<std::unique_ptr<Peer>> peers;
  int n = 0;
  for (int g = 0; g < o.groups; ++g) {
    const std::string group = "1203630000000" + std::to_string(10000 + g) + "@g.us";
    for (int s = 0; s < o.senders; ++s, ++n) {
      peers.push_back(std::make_unique<Peer>());
      Peer& p = *peers.back();
      p.repo.injectE2ESession(FakeWaServer::kJid, c.bundle(size_t(n)));
      const std::string me = pnJid(n);
      auto genc = p.repo.encryptGroupMessage(group, me, p.encode(text("hi group")));
      proto::Message skdm;
      skdm.mutable_senderkeydistributionmessage()->set_groupid(group);
      skdm.mutable_senderkeydistributionmessage()->set_axolotlsenderkeydistributionmessage(
          std::string(genc.senderKeyDistributionMessage.begin(), genc.senderKeyDistributionMessage.end()));
      auto enc = p.repo.encryptMessage(FakeWaServer::kJid, p.encode(skdm));
      first.push_back(messageNode(group, "G" + std::to_string(n),
                                  {encNode(enc.type, enc.ciphertext), encNode("skmsg", genc.ciphertext)}, me));
      for (int k = 1; k < o.msgs; ++k) {
        auto e = p.repo.encryptGroupMessage(group, me, p.encode(text("group message " + std::to_string(k))));
        rest.push_back(messageNode(group, "G" + std::to_string(n) + "_" + std::to_string(k),
                                   {encNode("skmsg", e.ciphertext)}, me));
      }
    }
  }
  // interleave the senders like a busy set of groups
  std::vector<BinaryNode> mixed;
  const size_t per = size_t(o.msgs - 1);
  for (size_t k = 0; k < per; ++k)
    for (size_t s = 0; s < peers.size(); ++s) mixed.push_back(rest[s * per + k]);
  deliverAll(c, first, first.size(), "group first (pkmsg+skmsg)");
  deliverAll(c, mixed, mixed.size(), "group skmsg");
}

// A contact whose pre-key bundle the fake server hands out (signed pre-key
// only, like tests/test_e2e.cpp's BundlePeer).
std::vector<BinaryNode> bundleNodes(const auth::AuthCreds& creds) {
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

void sendGroup(const Options& o) {
  const std::string group = "120363000000000000@g.us";
  // members' key material first: the socket reads the directory on demand
  std::vector<auth::AuthCreds> members;
  for (int i = 0; i < o.members; ++i) members.push_back(auth::initAuthCreds());
  auth::Config cfg;
  cfg.shouldSyncHistoryMessage = [](const proto::Message_HistorySyncNotification&) { return false; };
  Options co = o;
  Client c(co, cfg);
  {
    std::lock_guard<std::mutex> lk(c.server.mtx_);
    c.server.usyncDevices["15551234567@s.whatsapp.net"] = {12};
    std::vector<BinaryNode> participants{
        binary::node("participant", {{"jid", "15551234567@s.whatsapp.net"}, {"type", "admin"}})};
    for (int i = 0; i < o.members; ++i) {
      const std::string jid = pnJid(i);
      std::vector<int> devs;
      for (int d = 0; d < o.devices; ++d) devs.push_back(d);
      c.server.usyncDevices[jid] = devs;
      c.server.usyncLids[jid] = lidJid(i);  // sessions live under the LID
      const std::string pnUser = jid.substr(0, jid.find('@')), lidUser = lidJid(i).substr(0, lidJid(i).find('@'));
      for (int d = 0; d < o.devices; ++d) {
        const std::string dev = d ? ":" + std::to_string(d) : "";
        c.server.keyBundles[pnUser + dev + "@s.whatsapp.net"] = bundleNodes(members[size_t(i)]);
        c.server.keyBundles[lidUser + dev + "@lid"] = bundleNodes(members[size_t(i)]);
      }
      participants.push_back(binary::node("participant", {{"jid", jid}}));
    }
    c.server.groups[group] = BinaryNode{
        "group",
        {{"id", "120363000000000000"}, {"subject", "Big"}, {"addressing_mode", "pn"}, {"creation", "1690000000"}},
        std::move(participants)};
  }
  const size_t devices = size_t(o.members) * size_t(o.devices);
  auto sentTo = [&](const std::string& id) {
    return c.server.waitForNode(
        [&](const BinaryNode& n) { return n.tag == "message" && binary::attrOr(n, "id") == id; }, 300s);
  };
  utils::AnyMessageContent content;
  content.text = "hello everyone";
  {
    Measure m("group send #1 (" + std::to_string(devices) + " dev)");
    const WAMessage sent = c.sock->sendMessage(group, content);
    if (!sentTo(sent.key.id)) throw std::runtime_error("first group message not sent");
    m.done(1, "msgs");
  }
  Measure m("group send, keys known");
  for (int k = 1; k < o.msgs; ++k) {
    const WAMessage sent = c.sock->sendMessage(group, content);
    if (!sentTo(sent.key.id)) throw std::runtime_error("group message not sent");
  }
  m.done(size_t(o.msgs - 1), "msgs");
}

Bytes zlibCompress(const std::string& in) {
  uLongf n = compressBound(uLong(in.size()));
  Bytes out(n);
  if (compress(out.data(), &n, reinterpret_cast<const Bytef*>(in.data()), uLong(in.size())) != Z_OK)
    throw std::runtime_error("compress");
  out.resize(n);
  return out;
}

void history(const Options& o) {
  Client c(o, auth::Config{});
  Peer phone;
  phone.repo.injectE2ESession(FakeWaServer::kJid, c.bundle(0));
  proto::HistorySync hs;
  hs.set_synctype(proto::HistorySync_HistorySyncType_INITIAL_BOOTSTRAP);
  hs.set_progress(100);
  for (int i = 0; i < o.chats; ++i) {
    auto* conv = hs.add_conversations();
    const std::string jid = pnJid(i);
    conv->set_id(jid);
    conv->set_name("Contact " + std::to_string(i));
    conv->set_unreadcount(uint32_t(i % 3));
    conv->set_conversationtimestamp(uint64_t(1700000000 - i));
    for (int k = 0; k < o.msgs; ++k) {
      auto* hm = conv->add_messages()->mutable_message();
      hm->mutable_key()->set_remotejid(jid);
      hm->mutable_key()->set_id("H" + std::to_string(i) + "_" + std::to_string(k));
      hm->mutable_key()->set_fromme(k % 2 == 0);
      hm->set_messagetimestamp(uint64_t(1690000000 + k));
      hm->mutable_message()->mutable_extendedtextmessage()->set_text("history message " + std::to_string(k) +
                                                                     " with some typical length of text");
      hm->set_status(proto::WebMessageInfo_Status_READ);
    }
    auto* map = hs.add_phonenumbertolidmappings();
    map->set_pnjid(jid);
    map->set_lidjid(lidJid(i));
  }
  const std::string raw = hs.SerializeAsString();
  proto::Message histMsg;
  auto* hn = histMsg.mutable_protocolmessage();
  hn->set_type(proto::Message_ProtocolMessage_Type_HISTORY_SYNC_NOTIFICATION);
  hn->mutable_historysyncnotification()->set_synctype(proto::Message_HistorySyncType_INITIAL_BOOTSTRAP);
  hn->mutable_historysyncnotification()->set_progress(100);
  hn->mutable_historysyncnotification()->set_initialhistbootstrapinlinepayload(toStr(zlibCompress(raw)));
  auto enc = phone.repo.encryptMessage(FakeWaServer::kJid, phone.encode(histMsg));
  BinaryNode n{
      "message",
      {{"from", "123456789:3@lid"}, {"id", "HIST1"}, {"t", "1700000100"}, {"type", "text"}, {"category", "peer"}},
      std::vector<BinaryNode>{encNode(enc.type, enc.ciphertext)}};
  std::printf("history payload: %.1f MiB raw, %.1f MiB compressed\n", double(raw.size()) / (1 << 20),
              double(hn->historysyncnotification().initialhistbootstrapinlinepayload().size()) / (1 << 20));
  Measure m("history sync");
  c.server.deliver(n);
  if (!c.waitFor([&] { return !c.history.empty(); })) throw std::runtime_error("no history set");
  m.done(size_t(o.chats) * size_t(o.msgs), "msgs");
}

}  // namespace

int main(int argc, char** argv) {
  wa::setThreadName("bench-main");
  if (argc < 2) {
    std::fprintf(stderr, "usage: %s recv|recv-group|send-group|history [--opt N] [--store file|memory]\n", argv[0]);
    return 2;
  }
  Options o;
  o.scenario = argv[1];
  for (int i = 2; i + 1 < argc; i += 2) {
    const std::string k = argv[i], v = argv[i + 1];
    if (k == "--store") {
      o.fileStore = v != "memory";
      o.fsync = v.find("nosync") == std::string::npos;
      o.cached = v.find("cached") != std::string::npos;
    } else if (k == "--peers") o.peers = std::stoi(v);
    else if (k == "--msgs") o.msgs = std::stoi(v);
    else if (k == "--groups") o.groups = std::stoi(v);
    else if (k == "--senders") o.senders = std::stoi(v);
    else if (k == "--members") o.members = std::stoi(v);
    else if (k == "--devices") o.devices = std::stoi(v);
    else if (k == "--chats") o.chats = std::stoi(v);
  }
  wa::log::setLevel(wa::log::Level::Warn);
  std::printf("scenario %s, %s key store\n", o.scenario.c_str(),
              !o.fileStore ? "memory"
              : o.fsync    ? (o.cached ? "cached file" : "file (MultiFileAuthState)")
                           : (o.cached ? "cached file without fsync" : "file without fsync"));
  if (o.scenario == "recv") recv(o);
  else if (o.scenario == "recv-group") recvGroup(o);
  else if (o.scenario == "send-group") sendGroup(o);
  else if (o.scenario == "history") history(o);
  else return 2;
  return ::testing::Test::HasFailure() ? 1 : 0;
}
