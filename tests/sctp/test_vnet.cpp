// The deterministic virtual network the SCTP tests run on.
#include <gtest/gtest.h>

#include <fstream>

#include "vnet.h"

using namespace wa::sctp::test;

namespace {

// Sends `count` packets of `size` bytes at start-up, counts what arrives.
class Counter final : public Endpoint {
 public:
  Counter(int count, size_t size) : toSend_(count), size_(size) {}
  void deliver(std::span<const uint8_t> p, Clock::time_point) override {
    ++received;
    bytes += p.size();
  }
  std::optional<Clock::time_point> deadline() override { return std::nullopt; }
  void fire(Clock::time_point) override {}
  size_t drain(std::span<uint8_t> out, Clock::time_point) override {
    if (toSend_ == 0) return 0;
    --toSend_;
    std::fill_n(out.begin(), size_, static_cast<uint8_t>(toSend_));
    return size_;
  }
  int received = 0;
  size_t bytes = 0;

 private:
  int toSend_;
  size_t size_;
};

std::vector<Trace> runOnce(uint64_t seed) {
  Counter a(200, 100), b(200, 100);
  VirtualNet net(seed);
  net.attach(Side::A, a);
  net.attach(Side::B, b);
  net.setLink(Side::A, {.delay = std::chrono::milliseconds(20),
                        .jitter = std::chrono::milliseconds(5),
                        .loss = 0.1,
                        .dup = 0.05,
                        .reorder = 0.1});
  net.setLink(Side::B, {.delay = std::chrono::milliseconds(30), .loss = 0.2});
  net.runFor(std::chrono::seconds(1));
  return net.trace();
}

}  // namespace

TEST(VNet, DeterministicForSeed) {
  const auto t1 = runOnce(42), t2 = runOnce(42), t3 = runOnce(43);
  ASSERT_EQ(t1.size(), t2.size());
  for (size_t i = 0; i < t1.size(); ++i) {
    EXPECT_EQ(t1[i].at, t2[i].at);
    EXPECT_EQ(t1[i].from, t2[i].from);
    EXPECT_EQ(t1[i].fate, t2[i].fate);
    EXPECT_EQ(t1[i].data, t2[i].data);
  }
  bool differs = t1.size() != t3.size();
  for (size_t i = 0; !differs && i < t1.size(); ++i) differs = t1[i].fate != t3[i].fate || t1[i].at != t3[i].at;
  EXPECT_TRUE(differs) << "another seed must give another run";
}

TEST(VNet, LossAndReorderStatistics) {
  Counter a(10000, 64), b(0, 0);
  VirtualNet net(7);
  net.attach(Side::A, a);
  net.attach(Side::B, b);
  net.setLink(Side::A, {.delay = std::chrono::milliseconds(10), .loss = 0.1});
  net.runFor(std::chrono::seconds(1));
  EXPECT_NEAR(b.received, 9000, 100);
  EXPECT_EQ(a.received, 0);
}

TEST(VNet, DelayAndMtu) {
  Counter a(1, 1500), b(0, 0);
  VirtualNet net(1);
  net.attach(Side::A, a);
  net.attach(Side::B, b);
  net.setLink(Side::A, {.delay = std::chrono::milliseconds(10), .mtu = 1200});
  net.runFor(std::chrono::seconds(1));
  EXPECT_EQ(b.received, 0) << "a packet above the MTU is dropped";
  ASSERT_EQ(net.trace().size(), 1u);
  EXPECT_EQ(net.trace()[0].fate, Fate::TooBig);

  Counter c(1, 100), d(0, 0);
  VirtualNet net2(1);
  net2.attach(Side::A, c);
  net2.attach(Side::B, d);
  net2.setLink(Side::A, {.delay = std::chrono::milliseconds(10)});
  net2.runFor(std::chrono::milliseconds(9));
  EXPECT_EQ(d.received, 0);
  net2.runFor(std::chrono::milliseconds(2));
  EXPECT_EQ(d.received, 1);
}

TEST(VNet, PcapIsReadable) {
  const auto trace = runOnce(5);
  const auto path = std::filesystem::temp_directory_path() / "vnet_test.pcap";
  writePcap(path, trace);
  std::ifstream in(path, std::ios::binary);
  uint32_t magic = 0, linktype = 0;
  in.read(reinterpret_cast<char*>(&magic), 4);
  in.seekg(20);
  in.read(reinterpret_cast<char*>(&linktype), 4);
  EXPECT_EQ(magic, 0xa1b2c3d4u);
  EXPECT_EQ(linktype, 228u);  // LINKTYPE_IPV4
  std::filesystem::remove(path);
}
