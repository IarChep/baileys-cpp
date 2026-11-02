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
#include <filesystem>
#include <fstream>
#include <future>
#include <mutex>
#include <numbers>
#include <thread>
#include <vector>

#include "binary/node_utils.h"
#include "socket_compat.h"
#include "utils/generics.h"
#include "voip/audio_io.h"
#include "voip/call.h"
#include "voip/media.h"
#include "voip/relay.h"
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
  return std::make_shared<Call>(std::weak_ptr<CallEngine>{}, kCallId, peer, false, false);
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
    const size_t to = (from + 1) % channels_.size();
    if (to != from && channels_[to]) {
      channels_[to]->send(m);
      ++forwarded;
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
  FakeRelay relay(2);
  relay.start();
  auto callA = engineLessCall(kY), callB = engineLessCall(kX);
  Events evB;
  auto pb = params(kY, kX, relay.ports[1], callB);
  evB.hook(pb);
  auto a = startRelayMedia(params(kX, kY, relay.ports[0], callA));
  auto b = startRelayMedia(std::move(pb));
  std::atomic<int> writes{0};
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
  std::mutex mu;
  std::function<bool(const binary::BinaryNode&)> onCall;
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
  void schedule(std::chrono::milliseconds, std::function<void()>) override {}
  std::string selfLid() override { return kX; }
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

TEST(VoipTsan, DestroyClientWhileWorkerDeliversTerminate) {
  for (int i = 0; i < kStress; ++i) {
    auto port = std::make_shared<ThreadPort>();
    auto client = std::make_unique<CallClient>(port);
    std::shared_ptr<Call> call;
    client->setOnIncomingCall([&](std::shared_ptr<Call> c) { call = std::move(c); });
    port->deliver(callStanza(
        "O", binary::node("offer", {{"call-id", "C"}, {"call-creator", kY}},
                          std::vector<binary::BinaryNode>{binary::node("enc", {{"type", "msg"}}, Bytes{1})})));
    ASSERT_TRUE(call);
    std::atomic<bool> destroyed{false};
    std::atomic<int> ends{0};
    call->setOnEnd([&](const std::string&) {
      if (destroyed) ADD_FAILURE() << "onEnd after ~CallClient";
      ++ends;
    });
    std::thread worker(
        [&] { port->deliver(callStanza("T", binary::node("terminate", {{"call-id", "C"}, {"call-creator", kY}}))); });
    client.reset();
    destroyed = true;
    worker.join();
    EXPECT_LE(ends.load(), 1);
    EXPECT_EQ(call->phase(), CallPhase::Ended);
  }
}
