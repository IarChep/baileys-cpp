// The relay media link: DTLS over UDP (mbedTLS, both roles on 127.0.0.1), and
// the pre-negotiated id 0 data channel over SCTP over that DTLS.
#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <future>
#include <string>
#include <thread>
#include <vector>

#include "socket_compat.h"
#include "voip/dtls.h"
#include "voip/relay.h"

using namespace wa;
using namespace wa::voip;
using namespace std::chrono_literals;
namespace sock = wa::net::sock;

namespace {

sock::Address loopback(uint16_t port) {
  auto a = *sock::parseIp("127.0.0.1");
  a.port = port;
  return a;
}

// Reads one application record, waiting up to `wait`.
std::string readRecord(DtlsSession& s, sock::Fd fd, std::chrono::milliseconds wait) {
  const auto deadline = std::chrono::steady_clock::now() + wait;
  uint8_t buf[2048];
  while (std::chrono::steady_clock::now() < deadline) {
    const long n = s.read(buf);
    if (n > 0) return std::string(reinterpret_cast<char*>(buf), static_cast<size_t>(n));
    if (n < 0) return "<closed>";
    sock::PollFd p{fd, sock::kReadable, 0};
    (void)sock::poll(&p, 1, 20);
  }
  return "<timeout>";
}

}  // namespace

TEST(VoipDtls, HandshakeAgainstMbedtlsServer) {
  uint16_t port = 0;
  const int server = nettest::udpLoopback(port);
  ASSERT_GE(server, 0);
  auto serverSide = std::async(std::launch::async, [server] {
    const auto peer = nettest::peekSource(server, 5000);
    if (!peer) return std::string("<no client>");
    DtlsSession s(server, *peer, DtlsRole::Server);
    if (!s.handshake(5s)) return std::string("<server handshake failed>");
    std::string got = readRecord(s, server, 5s);
    const std::string reply = "pong:" + got;
    s.write({reinterpret_cast<const uint8_t*>(reply.data()), reply.size()});
    // Wait for the client's close_notify so the reply is not cut off by our own.
    if (readRecord(s, server, 5s) != "<closed>") got += " (no close_notify)";
    return got;
  });

  const sock::Fd fd = sock::openUdp(sock::Family::V4);
  ASSERT_GE(fd, 0);
  {
    DtlsSession c(fd, loopback(port));
    ASSERT_TRUE(c.handshake(5s));
    const std::string ping = "ping";
    EXPECT_EQ(c.write({reinterpret_cast<const uint8_t*>(ping.data()), ping.size()}), 4);
    EXPECT_EQ(readRecord(c, fd, 5s), "pong:ping");
  }  // close_notify
  EXPECT_EQ(serverSide.get(), "ping");
  sock::close(fd);
  nettest::closeSock(server);
}

TEST(VoipDtls, HandshakeWithNobodyTimesOut) {
  uint16_t port = 0;
  const int silent = nettest::udpLoopback(port);  // bound, never answers
  ASSERT_GE(silent, 0);
  const sock::Fd fd = sock::openUdp(sock::Family::V4);
  DtlsSession c(fd, loopback(port));
  const auto t0 = std::chrono::steady_clock::now();
  EXPECT_FALSE(c.handshake(300ms));
  EXPECT_LT(std::chrono::steady_clock::now() - t0, 2s);
  sock::close(fd);
  nettest::closeSock(silent);
}

TEST(VoipRelay, DataChannelOverDtlsLoopback) {
  uint16_t port = 0;
  const int server = nettest::udpLoopback(port);
  ASSERT_GE(server, 0);
  constexpr int kMessages = 10;
  std::promise<void> clientDone;
  auto serverSide = std::async(std::launch::async, [server, done = clientDone.get_future()] {
    std::vector<std::string> got;
    const auto peer = nettest::peekSource(server, 5000);
    if (!peer) return got;
    auto relay = RelayChannel::accept(server, *peer, 5s);
    if (!relay) return got;
    while (got.size() < kMessages)
      if (auto m = relay->recv(5s)) got.emplace_back(m->begin(), m->end());
      else break;
    for (int i = 0; i < kMessages; ++i) {
      const std::string s = "down " + std::to_string(i);
      relay->send({reinterpret_cast<const uint8_t*>(s.data()), s.size()});
    }
    // Keep the association serviced (SACKs) until the client has everything.
    while (done.wait_for(0ms) != std::future_status::ready) (void)relay->recv(20ms);
    return got;
  });

  auto relay = RelayChannel::connect(loopback(port), 5s);
  ASSERT_TRUE(relay);
  EXPECT_GE(relay->fd(), 0);
  for (int i = 0; i < kMessages; ++i) {
    const std::string s = "up " + std::to_string(i);
    relay->send({reinterpret_cast<const uint8_t*>(s.data()), s.size()});
  }
  std::vector<std::string> down;
  while (down.size() < kMessages)
    if (auto m = relay->recv(5s)) down.emplace_back(m->begin(), m->end());
    else break;
  clientDone.set_value();
  EXPECT_FALSE(relay->closed());
  relay.reset();

  // The channel is unordered: compare as sets.
  std::vector<std::string> up = serverSide.get(), wantUp, wantDown;
  for (int i = 0; i < kMessages; ++i) {
    wantUp.push_back("up " + std::to_string(i));
    wantDown.push_back("down " + std::to_string(i));
  }
  std::ranges::sort(up);
  std::ranges::sort(down);
  std::ranges::sort(wantUp);
  std::ranges::sort(wantDown);
  EXPECT_EQ(up, wantUp);
  EXPECT_EQ(down, wantDown);
}

TEST(VoipRelay, ConnectToNobodyFails) {
  uint16_t port = 0;
  const int silent = nettest::udpLoopback(port);
  ASSERT_GE(silent, 0);
  EXPECT_FALSE(RelayChannel::connect(loopback(port), 300ms));
  nettest::closeSock(silent);
}
