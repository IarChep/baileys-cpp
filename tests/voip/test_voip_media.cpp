// The media of a call (src/voip/media) against an in-test relay: DTLS + SCTP
// accepted on loopback, the STUN allocate answered, RTP/RTCP forwarded between
// two media instances keyed X->Y and Y->X. Also WAV I/O, the playout, and the
// TSan stress cases (run them in the BAILEYS_SANITIZE=thread build).
#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <fstream>
#include <future>
#include <mutex>
#include <numbers>
#include <numeric>
#include <thread>
#include <vector>

#include "binary/node_utils.h"
#include "socket_compat.h"
#include "utils/generics.h"
#include "voip/audio_io.h"
#include "voip/call.h"
#include "voip/call_engine.h"
#include "voip/codec.h"
#include "voip/media.h"
#include "voip/relay.h"
#include "voip/rtp.h"
#include "voip/stun.h"

using namespace wa;
using namespace wa::voip;
using namespace std::chrono_literals;

namespace {

#if defined(__SANITIZE_THREAD__)
constexpr int kStress = 1000;
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
constexpr int kStress = 1000;
#else
constexpr int kStress = 50;
#endif
#else
constexpr int kStress = 50;
#endif

// Instrumented builds run the in-test relay slowly enough to overflow its UDP buffers on
// a 20 KB keyframe burst: video loses packets there the way a real network does.
#if defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__)
constexpr bool kLossyBuild = true;
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer) || __has_feature(address_sanitizer)
constexpr bool kLossyBuild = true;
#else
constexpr bool kLossyBuild = false;
#endif
#else
constexpr bool kLossyBuild = false;
#endif

const std::string kCallId = "00112233445566778899AABBCCDDEEFF";
const std::string kX = "111111111:3@lid", kY = "222222222:5@lid";
const Bytes kRelayKey{'r', 'e', 'l', 'a', 'y', '-', 'k', 'e', 'y'};

struct Sine final : AudioSource {
  double hz, phase = 0;
  explicit Sine(double f) : hz(f) {}
  bool read(std::span<float, kAudioFrameSamples> out) override {
    for (float& s : out) {
      s = static_cast<float>(0.5 * std::sin(phase));
      phase += 2 * std::numbers::pi * hz / kAudioSampleRate;
    }
    return true;
  }
};

struct Collector {
  std::mutex m;
  std::vector<float> pcm;
  std::atomic<int> frames{0};
  std::shared_ptr<AudioSink> sink() {
    return pcmSink([this](std::span<const float> f) {
      std::lock_guard<std::mutex> lk(m);
      pcm.insert(pcm.end(), f.begin(), f.end());
      ++frames;
    });
  }
};

// Best normalised correlation of the tail of `got` with a sine of `hz` over one period of lags.
double toneCorrelation(const std::vector<float>& got, double hz) {
  const size_t n = std::min<size_t>(got.size(), 8000), from = got.size() - n;
  double best = 0;
  for (int lag = 0; lag < 64; ++lag) {
    double xy = 0, xx = 0, yy = 0;
    for (size_t i = 0; i < n; ++i) {
      const double y = std::sin(2 * std::numbers::pi * hz * static_cast<double>(i + lag) / kAudioSampleRate);
      xy += got[from + i] * y;
      xx += got[from + i] * got[from + i];
      yy += y * y;
    }
    if (xx > 0) best = std::max(best, xy / std::sqrt(xx * yy));
  }
  return best;
}

std::shared_ptr<Call> engineLessCall(const std::string& peer) {
  return std::make_shared<Call>(std::weak_ptr<Engine>{}, kCallId, peer, false, false);
}

struct Events {
  std::mutex m;
  std::condition_variable cv;
  int active = 0;
  std::vector<std::string> ended;
  void hook(MediaParams& p) {
    p.onActive = [this] {
      std::lock_guard<std::mutex> lk(m);
      ++active;
      cv.notify_all();
    };
    p.onEnded = [this](const std::string& r) {
      std::lock_guard<std::mutex> lk(m);
      ended.push_back(r);
      cv.notify_all();
    };
  }
  template <class P>
  bool waitFor(P p, std::chrono::milliseconds t) {
    std::unique_lock<std::mutex> lk(m);
    return cv.wait_for(lk, t, p);
  }
};

MediaParams params(const std::string& self, const std::string& peer, uint16_t relayPort, std::shared_ptr<Call> call) {
  MediaParams p;
  p.callId = kCallId;
  p.selfLid = self;
  p.peerLid = peer;
  p.callKey = Bytes(32, 0x42);
  p.relay.key = kRelayKey;
  p.relay.tokens = {Bytes{'t', 'o', 'k'}};
  p.relay.endpoints.push_back({1, 0, 5, "loop", false, 0x7f000001, relayPort});
  p.call = call;
  p.relayTimeout = 2s;  // shorter than the loopback call: a timeout that ignores the relay's answers shows
  return p;
}

// The relay's side for some clients on their own loopback ports: answers the
// allocate and pings, forwards everything else to the other client.
class FakeRelay {
 public:
  explicit FakeRelay(int clients) {
    for (int i = 0; i < clients; ++i) {
      uint16_t port = 0;
      fds_.push_back(nettest::udpLoopback(port));
      ports.push_back(port);
    }
  }
  ~FakeRelay() {
    stop();
    for (size_t i = channels_.size(); i < fds_.size(); ++i) nettest::closeSock(fds_[i]);
  }
  void start() {
    thread_ = std::jthread([this](std::stop_token st) { run(st); });
  }
  void stop() {
    thread_.request_stop();
    if (thread_.joinable()) thread_.join();
  }
  std::vector<uint16_t> ports;
  std::atomic<int> allocates{0}, pings{0}, forwarded{0}, bindingSuccesses{0};
  std::atomic<bool> silent{false}, ready{false};
  std::atomic<int> sendBindingRequest{-1};  // client index
  std::atomic<int> forwardedFrom[2]{};
  std::atomic<int> dropVideoPacket{-1};
  std::mutex injectMtx;
  std::deque<Bytes> injected;  // sent to client 0 as if from the peer
  void inject(Bytes m) {
    std::lock_guard<std::mutex> lk(injectMtx);
    injected.push_back(std::move(m));
  }  // index among client 0's video packets
  int videoFromFirst = 0;
  std::array<uint8_t, 12> bindingTx{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2};
  std::mutex orderMtx;
  std::vector<std::string> firstKinds;  // per client: what its first message was

 private:
  void run(const std::stop_token& st) {
    std::vector<std::future<std::unique_ptr<RelayChannel>>> accepting;
    for (int fd : fds_)
      accepting.push_back(std::async(std::launch::async, [fd] {
        const auto peer = nettest::peekSource(fd, 5000);
        return peer ? RelayChannel::accept(fd, *peer, 5s) : nullptr;
      }));
    for (auto& f : accepting) channels_.push_back(f.get());
    firstKinds.assign(channels_.size(), "");
    ready = true;
    while (!st.stop_requested()) {
      for (size_t i = 0; i < channels_.size(); ++i) {
        if (!channels_[i]) continue;
        if (i == 0) {
          std::deque<Bytes> out;
          {
            std::lock_guard<std::mutex> lk(injectMtx);
            out.swap(injected);
          }
          for (const auto& m : out) channels_[0]->send(m);
        }
        if (sendBindingRequest == static_cast<int>(i)) {
          sendBindingRequest = -1;
          channels_[i]->send(encodeStun(kStunBindingRequest, bindingTx, {}, kRelayKey, true));
        }
        while (auto m = channels_[i]->recv(2ms)) onMessage(i, *m);
      }
    }
  }
  void onMessage(size_t from, const Bytes& m) {
    const auto kind = classify(m);
    {
      std::lock_guard<std::mutex> lk(orderMtx);
      if (firstKinds[from].empty()) firstKinds[from] = kind == PacketKind::Stun ? "stun" : "media";
    }
    if (silent) return;
    if (kind == PacketKind::Stun) {
      StunTransactionId tx{};
      std::copy_n(m.begin() + 8, 12, tx.begin());
      const auto type = stunType(m);
      if (type == kStunAllocateRequest) {
        ++allocates;
        channels_[from]->send(encodeStun(kStunAllocateSuccess, tx, {}, kRelayKey, true));
      } else if (type == kStunWhatsappPing) {
        ++pings;
        channels_[from]->send(encodeStun(kStunWhatsappPong, tx, {}, {}, false));
      } else if (type == kStunBindingSuccess && tx == bindingTx) {
        ++bindingSuccesses;
      }
      return;
    }
    if (from == 0 && kind == PacketKind::Rtp && m.size() > 1 && (m[1] & 0x7f) == 97 &&
        videoFromFirst++ == dropVideoPacket)
      return;  // lost on the way
    const size_t to = (from + 1) % channels_.size();
    if (to != from && channels_[to]) {
      channels_[to]->send(m);
      ++forwarded;
      ++forwardedFrom[from];
    }
  }
  std::vector<int> fds_;
  std::vector<std::unique_ptr<RelayChannel>> channels_;  // takes fds_ over
  std::jthread thread_;
};

}  // namespace

TEST(VoipMedia, LoopbackRelayCallExchangesAudio) {
  FakeRelay relay(2);
  relay.start();
  auto callA = engineLessCall(kY), callB = engineLessCall(kX);
  callA->setSource(std::make_shared<Sine>(440));
  callB->setSource(std::make_shared<Sine>(660));
  Collector heardByA, heardByB;
  callA->setSink(heardByA.sink());
  callB->setSink(heardByB.sink());
  Events evA, evB;
  auto pa = params(kX, kY, relay.ports[0], callA), pb = params(kY, kX, relay.ports[1], callB);
  evA.hook(pa);
  evB.hook(pb);
  auto a = startRelayMedia(std::move(pa));
  auto b = startRelayMedia(std::move(pb));

  EXPECT_TRUE(evA.waitFor([&] { return evA.active == 1; }, 10s)) << "A never heard authenticated audio";
  EXPECT_TRUE(evB.waitFor([&] { return evB.active == 1; }, 10s));
  const auto deadline = std::chrono::steady_clock::now() + 15s;
  while ((heardByA.frames < 60 || heardByB.frames < 60) && std::chrono::steady_clock::now() < deadline)
    std::this_thread::sleep_for(50ms);
  a.reset();
  b.reset();
  relay.stop();
  ASSERT_GE(heardByB.frames.load(), 40);
  ASSERT_GE(heardByA.frames.load(), 40);
  EXPECT_GE(toneCorrelation(heardByB.pcm, 440), 0.8);
  EXPECT_GE(toneCorrelation(heardByA.pcm, 660), 0.8);
  RecordProperty("correlation440", std::to_string(toneCorrelation(heardByB.pcm, 440)));
  EXPECT_GE(relay.allocates.load(), 2);
  EXPECT_GE(relay.pings.load(), 2);
  EXPECT_EQ(relay.firstKinds, (std::vector<std::string>{"stun", "stun"}));  // allocate before any RTP
  EXPECT_EQ(evA.active, 1);
  EXPECT_TRUE(evA.ended.empty()) << "a stopped media does not report an end";
}

TEST(VoipMedia, RelaySilentEndsCall) {
  uint16_t port = 0;
  const int silent = nettest::udpLoopback(port);  // UDP blocked / nobody there
  ASSERT_GE(silent, 0);
  Events ev;
  auto p = params(kX, kY, port, engineLessCall(kY));
  p.relayTimeout = 400ms;
  ev.hook(p);
  const auto t0 = std::chrono::steady_clock::now();
  auto media = startRelayMedia(std::move(p));
  ASSERT_TRUE(ev.waitFor([&] { return !ev.ended.empty(); }, 5s));
  EXPECT_EQ(ev.ended, std::vector<std::string>{"relay_timeout"});
  EXPECT_LT(std::chrono::steady_clock::now() - t0, 3s);
  media.reset();
  nettest::closeSock(silent);
}

TEST(VoipMedia, RelayThatNeverAnswersTheAllocateEndsCall) {
  FakeRelay relay(1);
  relay.silent = true;  // the link comes up, the allocate is never answered
  relay.start();
  Events ev;
  auto p = params(kX, kY, relay.ports[0], engineLessCall(kY));
  p.relayTimeout = 1500ms;
  ev.hook(p);
  auto media = startRelayMedia(std::move(p));
  ASSERT_TRUE(ev.waitFor([&] { return !ev.ended.empty(); }, 10s));
  EXPECT_EQ(ev.ended, std::vector<std::string>{"relay_timeout"});
  EXPECT_TRUE(relay.ready);
}

TEST(VoipMedia, UnusableRelayEndsCall) {
  Events ev;
  auto p = params(kX, kY, 9, engineLessCall(kY));
  p.relay.tokens.clear();  // the endpoint's token is missing
  ev.hook(p);
  auto media = startRelayMedia(std::move(p));
  ASSERT_TRUE(ev.waitFor([&] { return !ev.ended.empty(); }, 5s));
  EXPECT_EQ(ev.ended, std::vector<std::string>{"relay_unusable"});
}

TEST(VoipMedia, AnswersBindingRequests) {
  FakeRelay relay(1);
  relay.start();
  Events ev;
  auto p = params(kX, kY, relay.ports[0], engineLessCall(kY));
  ev.hook(p);
  auto media = startRelayMedia(std::move(p));
  const auto deadline = std::chrono::steady_clock::now() + 10s;
  while (!relay.ready && std::chrono::steady_clock::now() < deadline) std::this_thread::sleep_for(10ms);
  relay.sendBindingRequest = 0;
  while (relay.bindingSuccesses == 0 && std::chrono::steady_clock::now() < deadline) std::this_thread::sleep_for(10ms);
  EXPECT_EQ(relay.bindingSuccesses.load(), 1);
}

TEST(VoipMedia, DestroyDuringActiveCallJoins) {
  FakeRelay relay(2);
  relay.start();
  auto callA = engineLessCall(kY), callB = engineLessCall(kX);
  callA->setSource(std::make_shared<Sine>(440));
  Collector heardByB;
  callB->setSink(heardByB.sink());
  Events evB;
  auto pb = params(kY, kX, relay.ports[1], callB);
  evB.hook(pb);
  auto a = startRelayMedia(params(kX, kY, relay.ports[0], callA));
  auto b = startRelayMedia(std::move(pb));
  ASSERT_TRUE(evB.waitFor([&] { return evB.active == 1; }, 10s));
  const auto t0 = std::chrono::steady_clock::now();
  b.reset();
  EXPECT_LT(std::chrono::steady_clock::now() - t0, 1s);
  const int frames = heardByB.frames;
  std::this_thread::sleep_for(300ms);
  EXPECT_EQ(heardByB.frames.load(), frames) << "the sink was written after the media was destroyed";
}

TEST(VoipMedia, PlayoutAlignsOnTheRtpTimeline) {
  std::vector<std::vector<float>> written;
  auto sink = pcmSink([&](std::span<const float> f) { written.emplace_back(f.begin(), f.end()); });
  Playout playout;
  const std::vector<float> ones(kAudioFrameSamples, 1.0f), twos(kAudioFrameSamples, 2.0f), shortTwos(320, 2.0f);
  playout.push(0, ones, sink.get());
  playout.push(960, shortTwos, sink.get());  // 20 ms of audio on a 60 ms step
  EXPECT_TRUE(written.empty()) << "prefill is two frames";
  playout.push(1920, ones, sink.get());
  ASSERT_EQ(written.size(), 2u);
  EXPECT_EQ(written[0], ones);
  EXPECT_EQ(std::count(written[1].begin(), written[1].end(), 2.0f), 320);
  EXPECT_EQ(std::count(written[1].begin(), written[1].end(), 0.0f), 640);  // padded with silence
  playout.push(1920 + 480, twos, sink.get());                              // overlap: only 480 samples of the ones play
  playout.push(1920 + 480 + 960, ones, sink.get());
  ASSERT_EQ(written.size(), 3u);
  EXPECT_EQ(std::count(written[2].begin(), written[2].end(), 1.0f), 480);
  playout.push(1920 + 480 + 960, twos, sink.get());  // a repeat starts over
  playout.push(1920 + 480 + 1920, twos, sink.get());
  EXPECT_EQ(written.size(), 3u);
}

TEST(AudioIo, WavRoundTrip) {
  const auto path = std::filesystem::temp_directory_path() / "wa_voip_roundtrip.wav";
  std::array<float, kAudioFrameSamples> frame;
  for (size_t i = 0; i < frame.size(); ++i) frame[i] = static_cast<float>(i) / kAudioFrameSamples - 0.5f;
  {
    auto rec = wavRecorder(path);
    rec->write(frame);
    rec->write(frame);
  }
  EXPECT_EQ(std::filesystem::file_size(path), 44u + 2 * 2 * kAudioFrameSamples);
  auto src = wavSource(path);
  std::array<float, kAudioFrameSamples> got;
  for (int n = 0; n < 2; ++n) {
    ASSERT_TRUE(src->read(got));
    for (size_t i = 0; i < got.size(); ++i) EXPECT_NEAR(got[i], frame[i], 1.0 / 16384) << i;
  }
  EXPECT_FALSE(src->read(got));

  // 8 kHz is refused, not resampled
  std::ofstream(path, std::ios::binary | std::ios::trunc)
      .write("RIFF\x24\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\x40\x1f\0\0\x80\x3e\0\0\x02\0\x10\0data\0\0\0\0", 44);
  EXPECT_THROW((void)wavSource(path), std::runtime_error);
  std::filesystem::remove(path);
}

TEST(AudioIo, AnnexBRecorderWritesAccessUnits) {
  const auto path = std::filesystem::temp_directory_path() / "wa_voip_recorder.h264";
  const Bytes a{0, 0, 0, 1, 0x67, 1, 2, 0, 0, 0, 1, 0x65, 3}, b{0, 0, 0, 1, 0x41, 4};
  {
    auto rec = annexBRecorder(path);
    rec->write({a, 0, 0, true});
    rec->write({b, 3000, 0, false});
  }
  std::ifstream in(path, std::ios::binary);
  const Bytes got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  Bytes want = a;
  want.insert(want.end(), b.begin(), b.end());
  EXPECT_EQ(got, want);
  std::filesystem::remove(path);
}

// ---------------------------------------------------------------- TSan stress

TEST(VoipTsan, HangupDuringMediaStartup) {
  uint16_t port = 0;
  const int silent = nettest::udpLoopback(port);
  for (int i = 0; i < kStress; ++i) {
    auto media = startRelayMedia(params(kX, kY, port, engineLessCall(kY)));
    // mostly racing the thread's start; every 10th time well inside the DTLS handshake's wait
    std::this_thread::sleep_for(i % 10 == 0 ? std::chrono::microseconds(30000)
                                            : std::chrono::microseconds(i % 7 * 100));
    const auto t0 = std::chrono::steady_clock::now();
    media.reset();  // while it dials
    ASSERT_LT(std::chrono::steady_clock::now() - t0, 300ms) << "stop did not cut the dialling short";
  }
  nettest::closeSock(silent);
}

TEST(VoipTsan, SwapSinkDuringPlayback) {
  std::atomic<int> writes{0};  // before the media: its sink may still run while they stop
  FakeRelay relay(2);
  relay.start();
  auto callA = engineLessCall(kY), callB = engineLessCall(kX);
  Events evB;
  auto pb = params(kY, kX, relay.ports[1], callB);
  evB.hook(pb);
  auto a = startRelayMedia(params(kX, kY, relay.ports[0], callA));
  auto b = startRelayMedia(std::move(pb));
  for (int i = 0; i < kStress; ++i) {
    callB->setSink(pcmSink([&](std::span<const float>) { ++writes; }));
    callA->setSource(std::make_shared<Sine>(200 + i % 7 * 100));
    if (i % 100 == 0) std::this_thread::sleep_for(5ms);
  }
  EXPECT_TRUE(evB.waitFor([&] { return evB.active == 1; }, 10s));
  const auto deadline = std::chrono::steady_clock::now() + 5s;
  while (writes == 0 && std::chrono::steady_clock::now() < deadline) std::this_thread::sleep_for(10ms);
  EXPECT_GT(writes.load(), 0);
}

namespace {

// A CallPort whose stanzas arrive from whichever thread calls deliver(), with the
// socket's copy-under-lock semantics for the hooks.
struct ThreadPort final : CallPort {
  explicit ThreadPort(std::string self = kX) : self_(std::move(self)) {}
  std::string self_;
  std::mutex mu;
  std::function<bool(const binary::BinaryNode&)> onCall;
  std::vector<std::function<void()>> scheduled;
  void runScheduled() {  // the "worker"
    std::vector<std::function<void()>> now;
    {
      std::lock_guard<std::mutex> lk(mu);
      now.swap(scheduled);
    }
    for (auto& t : now) t();
  }
  void hook(std::function<bool(const binary::BinaryNode&)> c, std::function<void(const binary::BinaryNode&)>) override {
    std::lock_guard<std::mutex> lk(mu);
    onCall = std::move(c);
  }
  bool deliver(const binary::BinaryNode& n) {
    std::function<bool(const binary::BinaryNode&)> f;
    {
      std::lock_guard<std::mutex> lk(mu);
      f = onCall;
    }
    return f && f(n);
  }
  void send(const binary::BinaryNode&) override {}
  void schedule(std::chrono::milliseconds d, std::function<void()> t) override {
    if (d.count() > 0) return;  // the accept fallback: not needed here
    std::lock_guard<std::mutex> lk(mu);
    scheduled.push_back(std::move(t));
  }
  std::string selfLid() override { return self_; }
  std::string newStanzaId() override { return "S"; }
  std::optional<std::string> lidForPn(const std::string&) override { return std::nullopt; }
  std::vector<std::string> devices(const std::string&) override { return {}; }
  std::vector<OfferDeviceKey> encrypt(const std::vector<std::string>&, const Bytes&) override { return {}; }
  Bytes decrypt(const std::string&, const std::string&, const Bytes&) override {
    proto::Message m;
    m.mutable_call()->set_callkey(std::string(32, 'k'));
    return utils::encodeWAMessage(m);
  }
  std::optional<Bytes> privacyToken(const std::string&) override { return std::nullopt; }
  Bytes deviceIdentity() override { return {}; }
};

binary::BinaryNode callStanza(const std::string& id, binary::BinaryNode action) {
  return binary::node("call", {{"from", kY}, {"id", id}}, std::vector<binary::BinaryNode>{std::move(action)});
}

}  // namespace

TEST(VoipTsan, CloseEngineWhileWorkerDeliversTerminate) {
  for (int i = 0; i < kStress; ++i) {
    auto port = std::make_shared<ThreadPort>();
    EventEmitter ev;  // outlives the engine
    std::atomic<bool> closed{false};
    std::atomic<int> ends{0};
    ev.on<CallStateChanged>([&](const CallStateChanged& s) {
      if (s.phase != CallPhase::Ended) return;
      if (closed) ADD_FAILURE() << "Ended after close()";
      ++ends;
    });
    auto engine = CallEngine::create(port, {}, ev);
    port->deliver(callStanza(
        "O", binary::node("offer", {{"call-id", "C"}, {"call-creator", kY}},
                          std::vector<binary::BinaryNode>{binary::node("enc", {{"type", "msg"}}, Bytes{1})})));
    auto call = engine->find("C");
    ASSERT_TRUE(call);
    std::thread worker([&] {
      port->deliver(callStanza("T", binary::node("terminate", {{"call-id", "C"}, {"call-creator", kY}})));
      port->runScheduled();
    });
    engine->close();
    closed = true;
    worker.join();
    port->runScheduled();  // events queued before close() reach nobody now
    EXPECT_LE(ends.load(), 1);
    EXPECT_EQ(call->phase(), CallPhase::Ended);
  }
}

// ---------------------------------------------------------------- video

namespace {

// An incoming video offer from `peer`, its relay our fake relay on `port`.
binary::BinaryNode videoOffer(const std::string& peer, uint16_t port) {
  using binary::node;
  using Kids = std::vector<binary::BinaryNode>;
  const auto relay =
      node("relay", {{"call-id", kCallId}},
           Kids{node("key", {}, kRelayKey), node("token", {{"id", "0"}}, Bytes{'t', 'o', 'k'}),
                node("te2", {{"relay_id", "1"}, {"relay_name", "loop"}, {"token_id", "0"}, {"is_fna", "1"}},
                     Bytes{127, 0, 0, 1, static_cast<uint8_t>(port >> 8), static_cast<uint8_t>(port)})});
  return node("call", {{"from", peer}, {"id", "O"}},
              Kids{node("offer", {{"call-id", kCallId}, {"call-creator", peer}},
                        Kids{node("audio", {{"rate", "16000"}}), node("video", {{"enc", "h.264"}}),
                             node("enc", {{"type", "msg"}}, Bytes{1}), relay})});
}

// Synthetic access units: an IDR every 10th, 50 B .. 20 KB, the index in every NAL body.
Bytes testAu(int i, uint8_t side) {
  const size_t size = 50 + static_cast<size_t>(i) * 677 % 20000;
  Bytes au{0, 0, 0, 1, static_cast<uint8_t>(i % 10 == 0 ? 0x65 : 0x41), 0x88};
  for (size_t k = 0; k < size; ++k) au.push_back(static_cast<uint8_t>(0x10 + (i * 31 + k + side) % 200));
  return au;
}

struct VideoCollector final : VideoSink {
  std::mutex m;
  std::vector<Bytes> aus;
  std::vector<int> rotations;
  void write(const VideoFrame& f) override {
    std::lock_guard<std::mutex> lk(m);
    aus.emplace_back(f.annexB.begin(), f.annexB.end());
    rotations.push_back(f.rotation);
  }
  size_t count() {
    std::lock_guard<std::mutex> lk(m);
    return aus.size();
  }
};

// Two clients in one video call through the fake relay: A (self X) and B (self Y).
struct VideoPair {
  FakeRelay relay{2};
  std::shared_ptr<ThreadPort> portA = std::make_shared<ThreadPort>(kX), portB = std::make_shared<ThreadPort>(kY);
  EventEmitter evA, evB;
  std::shared_ptr<CallEngine> a = CallEngine::create(portA, {}, evA), b = CallEngine::create(portB, {}, evB);
  std::shared_ptr<Call> callA, callB;
  std::shared_ptr<VideoCollector> seenByA = std::make_shared<VideoCollector>(),
                                  seenByB = std::make_shared<VideoCollector>();
  std::jthread worker{[this](std::stop_token st) {
    while (!st.stop_requested()) {
      portA->runScheduled();
      portB->runScheduled();
      std::this_thread::sleep_for(2ms);
    }
  }};

  bool start() {
    relay.start();
    portA->deliver(videoOffer(kY, relay.ports[0]));
    portB->deliver(videoOffer(kX, relay.ports[1]));
    callA = a->find(kCallId);
    callB = b->find(kCallId);
    if (!callA || !callB) return false;
    callA->setVideoSink(seenByA);
    callB->setVideoSink(seenByB);
    callA->answer();
    callB->answer();
    // media up both ways before the first frame (the send queue holds 8)
    const auto end = std::chrono::steady_clock::now() + 10s;
    const auto up = [&] { return relay.forwardedFrom[0] >= 10 && relay.forwardedFrom[1] >= 10; };
    while (!up() && std::chrono::steady_clock::now() < end) std::this_thread::sleep_for(10ms);
    return up();
  }
  void send(int frames) {
    for (int i = 0; i < frames; ++i) {
      callA->sendVideo(testAu(i, 0), 33ms);
      callB->sendVideo(testAu(i, 1), 33ms);
      std::this_thread::sleep_for(33ms);
    }
  }
  bool waitFor(VideoCollector& c, size_t n) {
    const auto end = std::chrono::steady_clock::now() + 15s;
    while (c.count() < n && std::chrono::steady_clock::now() < end) std::this_thread::sleep_for(10ms);
    std::this_thread::sleep_for(200ms);  // and nothing more
    return c.count() == n;
  }
  ~VideoPair() {
    worker.request_stop();
    worker.join();
    a->close();
    b->close();
    relay.stop();
  }
};

}  // namespace

TEST(VoipMedia, LoopbackVideoBothWaysWithAudio) {
  Collector heard;  // outlives the media writing into it
  VideoPair v;
  ASSERT_TRUE(v.start());
  v.callA->setSource(std::make_shared<Sine>(440));
  v.callB->setSink(heard.sink());
  v.callA->setVideoOrientation(1);
  v.send(30);
  // Which sent AU each received one is: every one must be an exact copy, in order.
  const auto indexes = [](VideoCollector& c, uint8_t side) {
    std::vector<int> out;
    for (const auto& au : c.aus) {
      int found = -1;
      for (int i = 0; i < 30 && found < 0; ++i)
        if (au == testAu(i, side)) found = i;
      out.push_back(found);
    }
    return out;
  };
  (void)v.waitFor(*v.seenByB, 30);
  (void)v.waitFor(*v.seenByA, 30);
  for (auto [c, side] : {std::pair{v.seenByB.get(), uint8_t{0}}, std::pair{v.seenByA.get(), uint8_t{1}}}) {
    std::lock_guard<std::mutex> lk(c->m);
    const auto got = indexes(*c, side);
    std::vector<int> all(30);
    std::iota(all.begin(), all.end(), 0);
    if (!kLossyBuild) {
      EXPECT_EQ(got, all);
    } else {  // losses may cut a later group of pictures, never corrupt or reorder one
      ASSERT_GE(got.size(), 10u);
      EXPECT_EQ(std::vector<int>(got.begin(), got.begin() + 10), std::vector<int>(all.begin(), all.begin() + 10));
      EXPECT_TRUE(std::ranges::is_sorted(got) && std::ranges::find(got, -1) == got.end());
    }
  }
  {
    std::lock_guard<std::mutex> lk(v.seenByB->m);
    for (int r : v.seenByB->rotations) EXPECT_EQ(r, 1);
  }
  EXPECT_TRUE(v.callA->receivingVideo());
  std::vector<float> pcm;
  {
    std::lock_guard<std::mutex> lk(heard.m);  // the media is still running
    pcm = heard.pcm;
  }
  EXPECT_GE(toneCorrelation(pcm, 440), 0.8) << "audio suffers from the video";
}

TEST(VoipMedia, LostVideoPacketAsksForKeyframeOnce) {
  std::atomic<int> asks{0};  // before the media: its handler may still run while they stop
  VideoPair v;
  v.relay.dropVideoPacket = 5;  // AUs 0..3 take packets 0, 1, 2-3, 4-6: the middle of AU 3
  ASSERT_TRUE(v.start());
  v.evA.on<CallKeyframeRequest>([&](const CallKeyframeRequest&) { ++asks; });
  v.send(30);
  std::vector<Bytes> want;
  for (int i : {0, 1, 2}) want.push_back(testAu(i, 0));
  for (int i = 10; i < 30; ++i) want.push_back(testAu(i, 0));
  (void)v.waitFor(*v.seenByB, want.size());
  {
    std::lock_guard<std::mutex> lk(v.seenByB->m);
    const auto& got = v.seenByB->aus;
    if (!kLossyBuild) {
      EXPECT_EQ(got, want) << "a broken picture and what depends on it never reach the sink";
    } else {  // AUs 3..9 never arrive; the next group of pictures (from AU 10) does
      ASSERT_GE(got.size(), 4u);
      EXPECT_EQ(std::vector<Bytes>(got.begin(), got.begin() + 4), std::vector<Bytes>(want.begin(), want.begin() + 4));
    }
  }
  EXPECT_GE(asks.load(), 1) << "the sender's encoder was asked for a keyframe";
  if (!kLossyBuild) {
    EXPECT_TRUE(v.waitFor(*v.seenByA, 30)) << "the other direction is untouched";
  }
}

TEST(VoipTsan, SendVideoAndSwapVideoSinkDuringCall) {
  VideoPair v;
  ASSERT_TRUE(v.start());
  std::jthread sender([&](std::stop_token st) {
    for (int i = 0; !st.stop_requested(); ++i) {
      v.callA->sendVideo(testAu(i % 30, 0), 33ms);
      std::this_thread::sleep_for(1ms);
    }
  });
  for (int i = 0; i < kStress; ++i) {
    v.callB->setVideoSink(std::make_shared<VideoCollector>());
    if (i % 100 == 0) std::this_thread::sleep_for(5ms);
  }
  sender.request_stop();
}

// What phones send audio on besides 120 (seen live: a call recorded no sound at all):
// MLow on its own type 122 and RFC 7587 Opus on 111 with its 48 kHz clock. App-data
// packets (119) far ahead in sequence must not disturb the audio's replay window.
TEST(VoipMedia, PeerAudioOnOtherPayloadTypesIsPlayed) {
  for (const uint8_t pt : {kPayloadTypeMlowSeparate, kPayloadTypeOpus48k}) {
    const AudioCodec codec = pt == kPayloadTypeOpus48k ? AudioCodec::Opus : AudioCodec::Mlow;
    auto encoder = makeAudioEncoder(codec);
    if (!encoder) GTEST_SKIP() << "no libopus";
    FakeRelay relay(1);
    relay.start();
    Collector heard;
    auto call = engineLessCall(kX);
    call->setSink(heard.sink());
    auto media = startRelayMedia(params(kY, kX, relay.ports[0], call));
    const auto end = std::chrono::steady_clock::now() + 10s;
    while (!relay.ready && std::chrono::steady_clock::now() < end) std::this_thread::sleep_for(10ms);
    ASSERT_TRUE(relay.ready);
    MediaPipeline peer(Bytes(32, 0x42), kX, kY, 0x01020304, 0);
    Sine tone(440);
    const uint32_t step = pt == kPayloadTypeOpus48k ? 2880 : 960;
    for (uint16_t i = 0; i < 40; ++i) {
      std::array<float, kAudioFrameSamples> f;
      tone.read(f);
      std::array<int16_t, kAudioFrameSamples> pcm;
      std::ranges::transform(f, pcm.begin(), [](float x) { return static_cast<int16_t>(x * 32767); });
      std::array<uint8_t, kMaxAudioPayload> out;
      const size_t n = encoder->encode(pcm, out);
      ASSERT_GT(n, 0u);
      const RtpHeader h{.marker = i == 0,
                        .payloadType = pt,
                        .seq = static_cast<uint16_t>(i + 1),
                        .timestamp = i * step,
                        .ssrc = 0x01020304,
                        .extProfile = kWhatsappExtProfile,
                        .extData = {}};
      relay.inject(peer.protectRtp(h, std::span(out).first(n)));
      if (i % 10 == 0) {  // app data, seq far ahead, same keys
        const RtpHeader a{.payloadType = 119,
                          .seq = static_cast<uint16_t>(30000 + i),
                          .ssrc = 0x05060708,
                          .extProfile = kWhatsappExtProfile,
                          .extData = {}};
        relay.inject(peer.protectRtp(a, Bytes{1, 2, 3}));
      }
      std::this_thread::sleep_for(5ms);
    }
    const auto end2 = std::chrono::steady_clock::now() + 5s;
    while (heard.frames < 30 && std::chrono::steady_clock::now() < end2) std::this_thread::sleep_for(10ms);
    media.reset();
    relay.stop();
    EXPECT_GE(heard.frames.load(), 30) << "payload type " << int(pt);
    EXPECT_GE(toneCorrelation(heard.pcm, 440), 0.8) << "payload type " << int(pt);
  }
}
