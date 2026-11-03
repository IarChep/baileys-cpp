// WebRTC data channels on SCTP (RFC 8831), DCEP (RFC 8832) and the threaded
// transport driver.
#include <gtest/gtest.h>

#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>

#include "packet_script.h"
#include "sctp/adapters.h"
#include "sctp/datachannel.h"
#include "vnet.h"

using namespace wa;
using namespace wa::sctp;
using namespace wa::sctp::test;

namespace {

struct Received {
  Bytes data;
  bool binary;
};

struct DcEnd final : Endpoint {
  explicit DcEnd(bool dtlsClient, const Options& o = {}) : assoc(o, {}), mux(assoc, dtlsClient) {
    mux.onRemoteChannel = [this](DataChannel& c) {
      remote.push_back(&c);
      c.onMessage = [this](std::span<const uint8_t> d, bool binary) {
        got.push_back({Bytes(d.begin(), d.end()), binary});
      };
    };
  }
  void deliver(std::span<const uint8_t> p, Clock::time_point now) override { assoc.handleInbound(p, now); }
  std::optional<Clock::time_point> deadline() override { return assoc.nextTimeout(); }
  void fire(Clock::time_point now) override { assoc.handleTimeout(now); }
  size_t drain(std::span<uint8_t> out, Clock::time_point now) override { return assoc.pollOutbound(out, now); }

  Association assoc;
  DataChannelMux mux;
  std::vector<DataChannel*> remote;
  std::vector<Received> got;
};

struct Pair {
  VirtualNet net{1};
  DcEnd a{true}, b{false};  // a is the DTLS client
  Pair() {
    net.attach(Side::A, a);
    net.attach(Side::B, b);
    net.setLink(Side::A, {.delay = 10ms});
    net.setLink(Side::B, {.delay = 10ms});
  }
  void connect() {
    a.assoc.connect(net.now());
    net.runFor(1s);
  }
  // Every user message on the wire, A to B: (stream, ppid, unordered).
  std::vector<std::tuple<uint16_t, uint32_t, bool>> messagesFromA() const {
    std::vector<std::tuple<uint16_t, uint32_t, bool>> out;
    for (const Trace& t : net.trace())
      if (t.from == Side::A)
        if (const auto p = PacketView::parse(t.data, false))
          for (const ChunkView& c : p->chunks())
            if (const auto i = c.type == ChunkType::IData ? IDataChunkView::parse(c) : std::nullopt)
              out.emplace_back(i->stream, i->ppidOrFsn, i->unordered);
    return out;
  }
  // The payload of the first user message with this PPID, A to B.
  Bytes payloadFromA(uint32_t ppid) const {
    for (const Trace& t : net.trace())
      if (t.from == Side::A)
        if (const auto p = PacketView::parse(t.data, false))
          for (const ChunkView& c : p->chunks())
            if (const auto i = c.type == ChunkType::IData ? IDataChunkView::parse(c) : std::nullopt)
              if (i->ppidOrFsn == ppid) return Bytes(i->payload.begin(), i->payload.end());
    return {};
  }
};

}  // namespace

// The WhatsApp relay's profile: negotiated channel 0, nothing of DCEP on the wire.
TEST(Dc, NegotiatedChannelId0Label) {
  Pair p;
  const ChannelInit init{.label = "pre-negotiated", .negotiatedId = 0};
  DataChannel* ca = p.a.mux.open(init);
  DataChannel* cb = p.b.mux.open(init);
  ASSERT_TRUE(ca && cb);
  int opened = 0;
  ca->onOpen = cb->onOpen = [&] { ++opened; };
  std::vector<Bytes> atA, atB;
  ca->onMessage = [&](std::span<const uint8_t> d, bool) { atA.emplace_back(d.begin(), d.end()); };
  cb->onMessage = [&](std::span<const uint8_t> d, bool) { atB.emplace_back(d.begin(), d.end()); };
  p.connect();
  EXPECT_EQ(opened, 2);
  EXPECT_TRUE(ca->isOpen());
  EXPECT_EQ(ca->id(), 0);
  ASSERT_EQ(ca->send(Bytes{1, 2, 3}), Error::None);
  ASSERT_EQ(cb->send(Bytes{4, 5}), Error::None);
  p.net.runFor(1s);
  EXPECT_EQ(atB, std::vector<Bytes>{(Bytes{1, 2, 3})});
  EXPECT_EQ(atA, std::vector<Bytes>{(Bytes{4, 5})});
  for (const auto& [stream, ppid, unordered] : p.messagesFromA()) EXPECT_NE(ppid, 50u);
}

// RFC 8832 §5.1 byte for byte, §6: ordered until the ACK arrives.
TEST(Dc, DcepOpenAck) {
  Pair p;
  p.connect();
  DataChannel* c = p.a.mux.open({.label = "chat",
                                 .protocol = "p",
                                 .type = ChannelType::PartialReliableRexmitUnordered,
                                 .reliability = 3,
                                 .priority = 512});
  ASSERT_TRUE(c);
  EXPECT_FALSE(c->isOpen());
  bool opened = false;
  c->onOpen = [&] { opened = true; };
  ASSERT_EQ(c->send(Bytes{9}), Error::None);  // before the ACK: allowed, ordered
  p.net.runFor(1s);
  EXPECT_TRUE(opened);
  EXPECT_EQ(p.payloadFromA(50), (Bytes{0x03, 0x81, 0x02, 0x00, 0, 0, 0, 3, 0, 4, 0, 1, 'c', 'h', 'a', 't', 'p'}));
  ASSERT_EQ(p.b.remote.size(), 1u);
  DataChannel& r = *p.b.remote[0];
  EXPECT_EQ(r.init().label, "chat");
  EXPECT_EQ(r.init().protocol, "p");
  EXPECT_EQ(r.init().type, ChannelType::PartialReliableRexmitUnordered);
  EXPECT_EQ(r.init().reliability, 3u);
  EXPECT_EQ(r.init().priority, 512);
  EXPECT_TRUE(r.isOpen());
  ASSERT_EQ(c->send(Bytes{10}), Error::None);  // after the ACK: unordered, as the channel says
  p.net.runFor(1s);
  ASSERT_EQ(p.b.got.size(), 2u);
  const auto wire = p.messagesFromA();
  ASSERT_EQ(wire.size(), 3u);
  EXPECT_EQ(wire[0], std::make_tuple(c->id(), 50u, false));  // OPEN
  EXPECT_EQ(wire[1], std::make_tuple(c->id(), 53u, false));  // before the ACK
  EXPECT_EQ(wire[2], std::make_tuple(c->id(), 53u, true));   // after it
}

// A channel opened before the association comes up waits for it.
TEST(Dc, OpenBeforeConnect) {
  Pair p;
  DataChannel* c = p.a.mux.open({.label = "early"});
  ASSERT_TRUE(c);
  EXPECT_EQ(c->send(Bytes{1}), Error::NotEstablished);
  p.connect();
  EXPECT_TRUE(c->isOpen());
  ASSERT_EQ(p.b.remote.size(), 1u);
  EXPECT_EQ(p.b.remote[0]->init().label, "early");
}

// RFC 8831 §6.6: an empty message is one zero byte with PPID 56 / 57, delivered empty.
TEST(Dc, EmptyMessagesUsePpid56And57) {
  Pair p;
  p.connect();
  DataChannel* c = p.a.mux.open({.label = "e"});
  p.net.runFor(1s);
  ASSERT_EQ(c->send(Bytes{}, false), Error::None);
  ASSERT_EQ(c->send(Bytes{}, true), Error::None);
  ASSERT_EQ(c->send(Bytes{'h', 'i'}, false), Error::None);
  ASSERT_EQ(c->send(Bytes{1}, true), Error::None);
  p.net.runFor(1s);
  ASSERT_EQ(p.b.got.size(), 4u);
  EXPECT_TRUE(p.b.got[0].data.empty());
  EXPECT_FALSE(p.b.got[0].binary);
  EXPECT_TRUE(p.b.got[1].data.empty());
  EXPECT_TRUE(p.b.got[1].binary);
  EXPECT_EQ(p.b.got[2].data, (Bytes{'h', 'i'}));
  EXPECT_FALSE(p.b.got[2].binary);
  EXPECT_TRUE(p.b.got[3].binary);
  const auto wire = p.messagesFromA();
  ASSERT_EQ(wire.size(), 5u);  // the OPEN, then these
  EXPECT_EQ(std::get<1>(wire[1]), 56u);
  EXPECT_EQ(std::get<1>(wire[2]), 57u);
  EXPECT_EQ(std::get<1>(wire[3]), 51u);
  EXPECT_EQ(std::get<1>(wire[4]), 53u);
}

// RFC 8831 §6.7: closing resets the stream each way; the id can be used again.
TEST(Dc, CloseResetsStream) {
  Pair p;
  p.connect();
  DataChannel* c = p.a.mux.open({.label = "x"});
  p.net.runFor(1s);
  ASSERT_EQ(p.b.remote.size(), 1u);
  DataChannel* r = p.b.remote[0];
  int closedA = 0, closedB = 0;
  c->onClose = [&] { ++closedA; };
  r->onClose = [&] { ++closedB; };
  ASSERT_EQ(c->send(Bytes{1}), Error::None);
  const uint16_t id = c->id();
  c->close();
  EXPECT_EQ(c->send(Bytes{2}), Error::StreamClosed);
  p.net.runFor(2s);
  EXPECT_EQ(closedA, 1);
  EXPECT_EQ(closedB, 1);
  ASSERT_EQ(p.b.got.size(), 1u);  // what was sent before close() still arrives
  EXPECT_EQ(r->send(Bytes{3}), Error::StreamClosed);
  DataChannel* again = p.a.mux.open({.label = "y"});
  ASSERT_TRUE(again);
  EXPECT_EQ(again->id(), id);
  ASSERT_EQ(again->send(Bytes{4}), Error::None);
  p.net.runFor(2s);
  ASSERT_EQ(p.b.remote.size(), 2u);
  EXPECT_EQ(p.b.remote[1]->init().label, "y");
  ASSERT_EQ(p.b.got.size(), 2u);
  EXPECT_EQ(p.b.got[1].data, Bytes{4});
}

// RFC 8832 §6: the DTLS client takes even stream ids, the server odd ones.
TEST(Dc, EvenOddStreamIds) {
  Pair p;
  p.connect();
  for (uint16_t want : {0, 2, 4}) EXPECT_EQ(p.a.mux.open({.label = "c"})->id(), want);
  for (uint16_t want : {1, 3}) EXPECT_EQ(p.b.mux.open({.label = "s"})->id(), want);
  EXPECT_EQ(p.a.mux.open({.label = "n", .negotiatedId = 0}), nullptr);  // taken
  p.net.runFor(1s);
  EXPECT_EQ(p.a.remote.size(), 2u);
  EXPECT_EQ(p.b.remote.size(), 3u);
}

// Channel types map onto the send options.
TEST(Dc, ReliabilityPoliciesReachTheSender) {
  Pair p;
  p.connect();
  DataChannel* c =
      p.a.mux.open({.label = "u", .type = ChannelType::PartialReliableRexmit, .reliability = 0, .negotiatedId = 8});
  DataChannel* r =
      p.b.mux.open({.label = "u", .type = ChannelType::PartialReliableRexmit, .reliability = 0, .negotiatedId = 8});
  ASSERT_TRUE(c && r);
  int got = 0;
  r->onMessage = [&](std::span<const uint8_t>, bool) { ++got; };
  p.net.setLink(Side::A, {.delay = 10ms, .loss = 0.5});
  for (int i = 0; i < 100; ++i) {
    ASSERT_EQ(c->send(Bytes(100, 1)), Error::None);
    p.net.runFor(10ms);
  }
  p.net.setLink(Side::A, {.delay = 10ms});
  p.net.runFor(20s);
  EXPECT_LT(got, 80);  // dropped for good: no retransmissions
  EXPECT_GT(got, 20);
}

// Malformed DCEP is ignored; the association carries on.
TEST(Dc, MalformedDcepIgnored) {
  VirtualNet net(2);
  DcEnd end(false);
  Association peer({}, {});
  struct Raw final : Endpoint {
    explicit Raw(Association& x) : a(x) {}
    void deliver(std::span<const uint8_t> p, Clock::time_point n) override { a.handleInbound(p, n); }
    std::optional<Clock::time_point> deadline() override { return a.nextTimeout(); }
    void fire(Clock::time_point n) override { a.handleTimeout(n); }
    size_t drain(std::span<uint8_t> o, Clock::time_point n) override { return a.pollOutbound(o, n); }
    Association& a;
  } raw(peer);
  net.attach(Side::A, raw);
  net.attach(Side::B, end);
  peer.connect(net.now());
  net.runFor(1s);
  const Bytes bad[] = {
      {0x03},                                         // truncated
      {0x03, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0},  // label length past the end
      {0x03, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},     // unknown channel type
      {0x7f, 1, 2, 3},                                // unknown message
      {0x02},                                         // ACK for nothing
  };
  // `end` is the DTLS server, so the peer's channels are on even ids.
  for (const Bytes& m : bad) ASSERT_EQ(peer.send(2, Ppid::DcepControl, m), Error::None);
  net.runFor(1s);
  EXPECT_TRUE(end.remote.empty());
  const Bytes good{0x03, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 'k'};
  ASSERT_EQ(peer.send(1, Ppid::DcepControl, good), Error::None);  // an odd id is ours to take
  net.runFor(1s);
  EXPECT_TRUE(end.remote.empty());
  ASSERT_EQ(peer.send(2, Ppid::DcepControl, good), Error::None);
  net.runFor(1s);
  ASSERT_EQ(end.remote.size(), 1u);
  EXPECT_EQ(end.remote[0]->init().label, "k");
}

// A peer restart loses the streams: DCEP channels close, negotiated ones stay.
TEST(Dc, RestartClosesDcepChannels) {
  PacketScript s;
  DataChannelMux mux(s.assoc(), true);  // takes the callbacks over from the script
  s.inject(init(1, 8, 8, 1));
  s.expect(ChunkType::InitAck);
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  s.connected = true;
  DataChannel* d = mux.open({.label = "d"});
  DataChannel* n = mux.open({.label = "n", .negotiatedId = 6});
  ASSERT_TRUE(d && n);
  bool closed = false;
  d->onClose = [&] { closed = true; };
  s.discardSent();
  s.inject(init(5, 8, 8, 100));
  s.expect(ChunkType::InitAck);
  s.peerTag = 5;
  s.echoCookie();
  s.expect(ChunkType::CookieAck);
  EXPECT_TRUE(closed);
  EXPECT_TRUE(n->isOpen());
  EXPECT_EQ(n->send(Bytes{1}), Error::None);
}

// ------------------------------------------------------------------ the threaded driver

namespace {

// Two datagram queues between two threads.
struct Pipe {
  std::mutex m;
  std::condition_variable cv;
  std::deque<Bytes> toA, toB;
  bool dead = false;
};

class PipeLink final : public PacketLink {
 public:
  PipeLink(Pipe& p, bool isA) : p_(p), isA_(isA) {}
  bool write(std::span<const uint8_t> packet) override {
    const std::lock_guard l(p_.m);
    if (p_.dead) return false;
    (isA_ ? p_.toB : p_.toA).emplace_back(packet.begin(), packet.end());
    p_.cv.notify_all();
    return true;
  }
  long read(std::span<uint8_t> out, std::chrono::milliseconds wait) override {
    std::unique_lock l(p_.m);
    auto& q = isA_ ? p_.toA : p_.toB;
    p_.cv.wait_for(l, wait, [&] { return !q.empty() || p_.dead; });
    if (p_.dead) return -1;
    if (q.empty()) return 0;
    const Bytes b = std::move(q.front());
    q.pop_front();
    std::copy(b.begin(), b.end(), out.begin());
    return static_cast<long>(b.size());
  }

 private:
  Pipe& p_;
  bool isA_;
};

}  // namespace

TEST(SctpTransportTest, MessagesOverThreads) {
  Pipe pipe;
  PipeLink la(pipe, true), lb(pipe, false);
  SctpTransport a(la, {}, true), b(lb, {}, false);
  const ChannelInit init{.label = "pre-negotiated", .negotiatedId = 0};
  DataChannel* ca = a.mux().open(init);
  DataChannel* cb = b.mux().open(init);
  std::atomic<int> got{0};
  cb->onMessage = [&](std::span<const uint8_t> d, bool) {
    if (d.size() == 3) ++got;
  };
  ca->onOpen = [&] {
    for (int i = 0; i < 100; ++i) ASSERT_EQ(ca->send(Bytes(3, 1)), Error::None);
  };
  std::thread tb([&] { b.runUntil([&] { return got == 100; }, 10s); });
  a.connect();
  EXPECT_TRUE(a.runUntil([&] { return got == 100; }, 10s));
  tb.join();
  EXPECT_EQ(got, 100);
}

// post() runs work on the transport thread; stop() ends runUntil from any thread.
TEST(SctpTsan, StopTransportFromOtherThread) {
  for (int i = 0; i < 1000; ++i) {
    Pipe pipe;
    PipeLink la(pipe, true);
    SctpTransport t(la, {}, true);
    t.connect();
    std::thread run([&] { EXPECT_FALSE(t.runUntil([] { return false; }, 10s)); });
    t.post([] {});
    t.stop();
    run.join();
  }
}

TEST(SctpTsan, CallbacksOnTransportThreadOnly) {
  Pipe pipe;
  PipeLink la(pipe, true), lb(pipe, false);
  SctpTransport a(la, {}, true), b(lb, {}, false);
  const ChannelInit init{.label = "c", .negotiatedId = 0};
  DataChannel* ca = a.mux().open(init);
  DataChannel* cb = b.mux().open(init);
  std::atomic<std::thread::id> threadA{}, threadB{};
  std::atomic<bool> wrongThread{false};
  std::atomic<int> got{0};
  std::atomic<bool> up{false};
  ca->onOpen = [&] {
    if (std::this_thread::get_id() != threadA) wrongThread = true;
    up = true;
  };
  cb->onMessage = [&](std::span<const uint8_t>, bool) {
    if (std::this_thread::get_id() != threadB) wrongThread = true;
    ++got;
  };
  std::thread tb([&] {
    threadB = std::this_thread::get_id();
    b.runUntil([&] { return got == 50; }, 10s);
  });
  std::thread ta([&] {
    threadA = std::this_thread::get_id();
    a.connect();
    a.runUntil([&] { return got == 50; }, 10s);
  });
  // From this third thread, sends go through post().
  while (!up) std::this_thread::yield();
  for (int i = 0; i < 50; ++i) a.post([&] { ASSERT_EQ(ca->send(Bytes{1}), Error::None); });
  ta.join();
  tb.join();
  EXPECT_FALSE(wrongThread);
  EXPECT_EQ(got, 50);
}

// A link that dies on the read side ends the run too, with nothing to write.
TEST(SctpTransportTest, DeadOnReadEndsRun) {
  struct DeadOnRead final : PacketLink {
    bool write(std::span<const uint8_t>) override { return true; }
    long read(std::span<uint8_t>, std::chrono::milliseconds) override { return -1; }
  } link;
  SctpTransport t(link, {}, true);
  const auto start = std::chrono::steady_clock::now();
  EXPECT_FALSE(t.runUntil([] { return false; }, 10s));
  EXPECT_LT(std::chrono::steady_clock::now() - start, 5s);
}

// A link that dies ends the run.
TEST(SctpTransportTest, DeadLinkEndsRun) {
  Pipe pipe;
  PipeLink la(pipe, true);
  SctpTransport t(la, {}, true);
  t.connect();
  {
    const std::lock_guard l(pipe.m);
    pipe.dead = true;
  }
  EXPECT_FALSE(t.runUntil([] { return false; }, 10s));
}
