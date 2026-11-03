// Fuzz target: the call signaling engine (src/voip/call) on a fake CallPort, run
// by a script of server stanzas built from templates (offer, preaccept, accept,
// relaylatency, transport, mute_v2, video, terminate, reject, call acks with and
// without error, odd tags) mixed with user actions (dial, answer, reject, hangup,
// mute, the accept timer and media reports firing, destroying the client).
// Invariants beyond no crash/UB: CallStateChanged{Ended} comes at most once per call and
// never once close() began; after it every call is Ended and every started media stopped.
#include <FuzzedDataProvider.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "binary/node_utils.h"
#include "events.h"
#include "utils/generics.h"
#include "voip/call.h"
#include "voip/call_engine.h"

using namespace wa;
using namespace wa::voip;
using binary::BinaryNode;
using binary::node;
using Kids = std::vector<BinaryNode>;

namespace {

const char* const kCallIds[] = {"A", "B", "C", ""};
const char* const kJids[] = {"77770007777@lid", "88880009999@lid", "88880009999:7@lid", "", "x@s.whatsapp.net"};
const char* const kTags[] = {"preaccept", "accept",    "relaylatency", "transport", "mute_v2",
                             "video",     "terminate", "reject",       "heartbeat", "enc_rekey"};

struct FakePort : CallPort {
  FuzzedDataProvider& in;
  std::function<bool(const BinaryNode&)> onCall;
  std::function<void(const BinaryNode&)> onAck;
  std::vector<std::function<void()>> timers;
  std::vector<std::string> sentIds;
  int nextId = 0;

  explicit FakePort(FuzzedDataProvider& p) : in(p) {}

  void hook(std::function<bool(const BinaryNode&)> c, std::function<void(const BinaryNode&)> a) override {
    onCall = std::move(c);
    onAck = std::move(a);
  }
  void send(const BinaryNode& n) override {
    if (in.ConsumeBool() && in.ConsumeBool() && in.ConsumeBool()) throw std::runtime_error("connection closed");
    sentIds.push_back(binary::attrOr(n, "id"));
  }
  void schedule(std::chrono::milliseconds, std::function<void()> task) override { timers.push_back(std::move(task)); }
  std::string selfLid() override { return "123456789:12@lid"; }
  std::string newStanzaId() override { return "S" + std::to_string(nextId++); }
  std::optional<std::string> lidForPn(const std::string&) override {
    if (in.ConsumeBool()) return std::nullopt;
    return "88880009999@lid";
  }
  std::vector<std::string> devices(const std::string& lid) override {
    std::vector<std::string> d;
    for (int i = in.ConsumeIntegralInRange(0, 2); i > 0; --i) d.push_back(lid);
    return d;
  }
  std::vector<OfferDeviceKey> encrypt(const std::vector<std::string>& devices, const Bytes&) override {
    std::vector<OfferDeviceKey> keys;
    for (const auto& d : devices) keys.push_back({d, Bytes{1, 2, 3}, in.ConsumeBool() ? "pkmsg" : "msg"});
    return keys;
  }
  Bytes decrypt(const std::string&, const std::string&, const Bytes&) override {
    switch (in.ConsumeIntegralInRange(0, 2)) {
      case 0: throw std::runtime_error("no session");
      case 1: {
        proto::Message m;
        m.mutable_call()->set_callkey(std::string(in.ConsumeIntegralInRange<size_t>(0, 40), 'k'));
        return utils::encodeWAMessage(m);
      }
      default: {
        const auto s = in.ConsumeRandomLengthString(64);
        return Bytes(s.begin(), s.end());
      }
    }
  }
  std::optional<Bytes> privacyToken(const std::string&) override { return std::nullopt; }
  Bytes deviceIdentity() override { return Bytes{9}; }
};

int liveMedia = 0;
struct FakeMedia : CallMedia {
  FakeMedia() { ++liveMedia; }
  ~FakeMedia() override { --liveMedia; }
  void rekeyPeer(const std::string&) override {}
};

template <size_t N>
std::string pick(FuzzedDataProvider& in, const char* const (&pool)[N]) {
  return pool[in.ConsumeIntegralInRange<size_t>(0, N - 1)];
}

Bytes someBytes(FuzzedDataProvider& in, size_t max) {
  const auto s = in.ConsumeRandomLengthString(max);
  return Bytes(s.begin(), s.end());
}

BinaryNode relay(FuzzedDataProvider& in, const std::string& callId) {
  Kids kids{node("key", {}, someBytes(in, 8)), node("token", {{"id", std::to_string(in.ConsumeIntegral<uint8_t>())}})};
  for (int i = in.ConsumeIntegralInRange(0, 3); i > 0; --i)
    kids.push_back(node("te2",
                        {{"relay_id", "1"},
                         {"token_id", std::to_string(in.ConsumeIntegral<uint8_t>())},
                         {"auth_token_id", in.ConsumeBool() ? "0" : "5"},
                         {"is_fna", in.ConsumeBool() ? "1" : "0"}},
                        in.ConsumeBool() ? Bytes{10, 0, 0, 1, 0x0d, 0x96} : someBytes(in, 8)));
  std::map<std::string, std::string> attrs{{"call-id", callId}};
  if (in.ConsumeBool()) {
    attrs["peer_pid"] = "2";
    kids.push_back(node("participant", {{"pid", "2"}, {"jid", pick(in, kJids)}}));
  }
  return node("relay", std::move(attrs), std::move(kids));
}

Bytes capability(FuzzedDataProvider& in) {
  switch (in.ConsumeIntegralInRange(0, 2)) {
    case 0: return Bytes(kCapabilityOffer.begin(), kCapabilityOffer.end());
    case 1: return Bytes(kCapabilityOpusOffer.begin(), kCapabilityOpusOffer.end());
    default: return someBytes(in, 9);
  }
}

BinaryNode offer(FuzzedDataProvider& in, const std::string& callId) {
  Kids kids{node("audio", {{"enc", "opus"}, {"rate", "16000"}})};
  if (in.ConsumeBool()) kids.push_back(node("video", {{"enc", "h.264"}}));
  if (in.ConsumeBool()) kids.push_back(node("capability", {{"ver", in.ConsumeBool() ? "1" : "x"}}, capability(in)));
  if (in.ConsumeBool())
    kids.push_back(node("enc", {{"v", "2"}, {"type", in.ConsumeBool() ? "pkmsg" : "msg"}}, Bytes{7}));
  if (in.ConsumeBool()) kids.push_back(relay(in, callId));
  std::map<std::string, std::string> attrs{{"call-id", callId}, {"call-creator", pick(in, kJids)}};
  if (in.ConsumeBool() && in.ConsumeBool()) attrs["is_call_ended"] = "1";
  if (in.ConsumeBool() && in.ConsumeBool()) attrs["type"] = "group";
  return node("offer", std::move(attrs), std::move(kids));
}

BinaryNode action(FuzzedDataProvider& in, const std::string& callId) {
  const std::string tag = pick(in, kTags);
  std::map<std::string, std::string> attrs{{"call-id", callId}, {"call-creator", pick(in, kJids)}};
  Kids kids;
  if (tag == "mute_v2") attrs["mute-state"] = in.ConsumeBool() ? "1" : "0";
  if (tag == "video") {
    attrs["state"] = std::to_string(in.ConsumeIntegralInRange(0, 12));
    if (in.ConsumeBool()) attrs["device_orientation"] = in.ConsumeRandomLengthString(3);
  }
  if (tag == "terminate" && in.ConsumeBool()) attrs["reason"] = in.ConsumeRandomLengthString(8);
  if (tag == "relaylatency")
    for (int i = in.ConsumeIntegralInRange(0, 2); i > 0; --i)
      kids.push_back(
          node("te", {{"latency", in.ConsumeRandomLengthString(12)}, {"relay_name", "r"}}, someBytes(in, 6)));
  if (in.ConsumeBool()) kids.push_back(node("capability", {{"ver", "1"}}, capability(in)));
  if (in.ConsumeBool()) kids.push_back(relay(in, callId));
  return node(tag, std::move(attrs), std::move(kids));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider in(data, size);
  auto port = std::make_shared<FakePort>(in);
  CallOptions opts;
  opts.enabled = true;
  opts.codecPolicy = in.ConsumeBool() ? AudioCodecPolicy::Auto : AudioCodecPolicy::OpusOnly;
  std::vector<MediaParams> started;  // their onActive / onEnded fire from the script
  opts.startMedia = [&started](MediaParams p) -> std::unique_ptr<CallMedia> {
    if (p.callKey.size() < 32 || p.callId.empty()) std::abort();
    started.push_back(std::move(p));
    return std::make_unique<FakeMedia>();
  };
  EventEmitter ev;  // outlives the engine
  std::vector<std::shared_ptr<Call>> calls;
  std::map<std::string, int> created, ended;  // per call id: a finished id may be offered again
  bool closing = false;
  ev.on<CallStateChanged>([&](const CallStateChanged& s) {
    if (s.phase != CallPhase::Ended || !created.contains(s.callId)) return;  // untracked: a dial that threw
    if (closing || ++ended[s.callId] > created[s.callId]) std::abort();
  });
  auto client = CallEngine::create(port, opts, ev);
  auto track = [&](std::shared_ptr<Call> c) {
    if (!c || std::ranges::find(calls, c) != calls.end()) return;
    ++created[c->id()];
    calls.push_back(std::move(c));
  };
  auto someCall = [&]() -> Call* {
    return calls.empty() ? nullptr : calls[in.ConsumeIntegralInRange<size_t>(0, calls.size() - 1)].get();
  };
  auto stanzaCallId = [&]() {
    if (!calls.empty() && in.ConsumeBool()) return someCall()->id();
    return pick(in, kCallIds);
  };

  for (int steps = 0; steps < 64 && in.remaining_bytes() > 0; ++steps) {
    try {
      switch (in.ConsumeIntegralInRange(0, 9)) {
        case 0: {
          const std::string id = stanzaCallId();
          if (port->onCall)
            port->onCall(node("call", {{"from", pick(in, kJids)}, {"id", "O" + id}}, Kids{offer(in, id)}));
          if (client) track(client->find(id));
          break;
        }
        case 1:
        case 2: {
          const std::string id = stanzaCallId();
          if (port->onCall)
            port->onCall(node("call", {{"from", pick(in, kJids)}, {"id", "X" + id}}, Kids{action(in, id)}));
          break;
        }
        case 3: {
          std::map<std::string, std::string> attrs{{"class", "call"}, {"type", "offer"}};
          attrs["id"] = !port->sentIds.empty() && in.ConsumeBool()
                            ? port->sentIds[in.ConsumeIntegralInRange<size_t>(0, port->sentIds.size() - 1)]
                            : in.ConsumeRandomLengthString(4);
          if (in.ConsumeBool()) attrs["error"] = std::to_string(in.ConsumeIntegral<uint16_t>());
          Kids kids;
          if (in.ConsumeBool()) kids.push_back(relay(in, stanzaCallId()));
          if (port->onAck) port->onAck(node("ack", std::move(attrs), std::move(kids)));
          break;
        }
        case 4:
          if (client) track(client->dial(in.ConsumeBool() ? "+15550009999" : "88880009999@lid", in.ConsumeBool()));
          break;
        case 5:
          if (auto* c = someCall()) (void)c->answer();
          break;
        case 6:
          if (auto* c = someCall()) {
            if (in.ConsumeBool()) (void)c->reject();
            else c->hangup();
          }
          break;
        case 7:
          if (auto* c = someCall()) {
            static const Bytes kIdr{0, 0, 0, 1, 0x65, 0x88}, kDelta{0, 0, 0, 1, 0x41, 0x9a};
            switch (in.ConsumeIntegralInRange(0, 8)) {
              case 0: c->setMuted(in.ConsumeBool()); break;
              case 1: c->startVideo(); break;
              case 2: c->stopVideo(); break;
              case 3: c->acceptVideo(); break;
              case 4: c->rejectVideo(); break;
              case 5: c->setVideoOrientation(in.ConsumeIntegralInRange(-2, 6)); break;
              case 6:
                c->sendVideo(in.ConsumeBool() ? kIdr : kDelta,
                             std::chrono::microseconds(in.ConsumeIntegral<int32_t>()));
                break;
              case 7: (void)c->takeVideo(); break;
              default: c->requestKeyframe(); break;
            }
          }
          break;
        case 8: {
          if (!started.empty() && in.ConsumeBool()) {
            auto& m = started[in.ConsumeIntegralInRange<size_t>(0, started.size() - 1)];
            in.ConsumeBool() ? m.onActive() : m.onEnded("relay_timeout");
          }
          auto timers = std::move(port->timers);
          port->timers.clear();
          for (auto& t : timers) t();
          break;
        }
        default:
          closing = true;
          if (client) client->close();
          client.reset();
          break;
      }
    } catch (const std::exception&) {  // the socket's interceptor catches these too
    }
  }
  closing = true;
  if (client) client->close();
  client.reset();
  for (auto& t : port->timers) t();  // late timers find no engine
  for (const auto& c : calls)
    if (c->phase() != CallPhase::Ended) std::abort();
  if (liveMedia != 0) std::abort();
  return 0;
}
