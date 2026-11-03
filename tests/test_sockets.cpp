// The socket backend (net/sockets.h): what the rest of the library relies on
// from it - the conformance check for any backend, built-in or your own. The
// peer ends are plain blocking sockets (socket_compat.h), independent of the
// backend under test.
#include <gtest/gtest.h>

#include <chrono>
#include <string>

#include "net/net.h"
#include "net/sockets.h"
#include "socket_compat.h"

using namespace wa::net;

namespace {

// A plain blocking listener on 127.0.0.1, any port.
int listenPlain(uint16_t& port) {
  sock::startup();  // Winsock, for the plain socket calls here
  const int l = static_cast<int>(::socket(AF_INET, SOCK_STREAM, 0));
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t len = sizeof a;
  if (l < 0 || ::bind(l, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(l, 4) != 0 ||
      ::getsockname(l, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
    nettest::closeSock(l);
    return -1;
  }
  port = ntohs(a.sin_port);
  return l;
}

}  // namespace

TEST(Sockets, ConnectToClosedPortFailsFast) {
  // Find a port nobody listens on: listen, note it, close.
  uint16_t port = 0;
  const int l = listenPlain(port);
  ASSERT_GE(l, 0);
  nettest::closeSock(l);
  // A refusal, not the deadline: Windows itself retries a refused SYN twice,
  // ~0.5 s apart, so "fast" is well under the 10 s deadline, not instant. On
  // NT 6.3 a WSAPoll-based wait would never see the refusal and time out.
  const auto t0 = std::chrono::steady_clock::now();
  auto refused = connect("127.0.0.1", port, false, ConnectOptions{}, deadlineIn(10000));
  ASSERT_FALSE(refused);
  EXPECT_EQ(refused.error().data, "net");
  const std::string what = refused.error().what();
  EXPECT_EQ(what.find("timed out"), std::string::npos) << what;
  EXPECT_LT(std::chrono::steady_clock::now() - t0, std::chrono::seconds(5));
}

TEST(Sockets, ParseIp) {
  const auto v4 = sock::parseIp("127.0.0.1");
  ASSERT_TRUE(v4);
  EXPECT_EQ(v4->family, sock::Family::V4);
  EXPECT_EQ(v4->ip[0], 127);
  EXPECT_EQ(v4->ip[3], 1);
  const auto v6 = sock::parseIp("::1");
  ASSERT_TRUE(v6);
  EXPECT_EQ(v6->family, sock::Family::V6);
  EXPECT_EQ(v6->ip[0], 0);
  EXPECT_EQ(v6->ip[15], 1);
  EXPECT_FALSE(sock::parseIp("example.com"));
  EXPECT_FALSE(sock::parseIp(""));
}

TEST(Sockets, Resolve) {
  const auto addrs = sock::resolve("127.0.0.1", 443, sock::Family::Any).value();
  ASSERT_FALSE(addrs.empty());
  EXPECT_EQ(addrs.front().family, sock::Family::V4);
  EXPECT_EQ(addrs.front().ip[0], 127);
  EXPECT_EQ(addrs.front().port, 443);
  for (const auto& a : sock::resolve("localhost", 80, sock::Family::V4).value()) EXPECT_EQ(a.family, sock::Family::V4);
  EXPECT_FALSE(sock::resolve("no-such-host.invalid", 80, sock::Family::Any));
}

TEST(Sockets, WakePairWakesPoll) {
  sock::Fd r = -1, w = -1;
  ASSERT_TRUE(sock::wakePair(r, w));
  sock::PollFd p{r, sock::kReadable, 0};
  EXPECT_EQ(sock::poll(&p, 1, 0), 0);
  sock::wakeSignal(w);
  sock::wakeSignal(w);
  EXPECT_EQ(sock::poll(&p, 1, 1000), 1);
  EXPECT_NE(p.revents & sock::kReadable, 0);
  sock::wakeDrain(r);
  p.revents = 0;
  EXPECT_EQ(sock::poll(&p, 1, 0), 0);
  sock::close(r);
  sock::close(w);
}

TEST(Sockets, LoopbackRoundTrip) {
  uint16_t port = 0;
  const int l = listenPlain(port);
  ASSERT_GE(l, 0);
  auto client = connect("127.0.0.1", port, false, ConnectOptions{}, deadlineIn(2000)).value();
  const int s = static_cast<int>(::accept(l, nullptr, nullptr));
  ASSERT_GE(s, 0);
  const uint8_t hello[] = {'h', 'i'};
  ASSERT_TRUE(writeAll(*client, hello, deadlineIn(2000)));
  char buf[8] = {};
  EXPECT_EQ(nettest::recvSome(s, buf, sizeof buf), 2);
  EXPECT_EQ(std::string(buf, 2), "hi");
  // and back, through the backend's recv + poll
  EXPECT_EQ(nettest::sendSome(s, "ok", 2), 2);
  uint8_t in[8] = {};
  EXPECT_EQ(readSome(*client, in, deadlineIn(2000)).value(), 2u);
  EXPECT_EQ(std::string(reinterpret_cast<char*>(in), 2), "ok");
  nettest::closeSock(s);
  EXPECT_EQ(readSome(*client, in, deadlineIn(2000)).value(), 0u);  // end of stream
  nettest::closeSock(l);
}

TEST(Sockets, UdpLoopbackRoundTrip) {
  // The peer: a plain blocking UDP socket on 127.0.0.1, any port.
  sock::startup();
  const int peer = static_cast<int>(::socket(AF_INET, SOCK_DGRAM, 0));
  ASSERT_GE(peer, 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t len = sizeof a;
  ASSERT_EQ(::bind(peer, reinterpret_cast<sockaddr*>(&a), sizeof a), 0);
  ASSERT_EQ(::getsockname(peer, reinterpret_cast<sockaddr*>(&a), &len), 0);
  auto to = *sock::parseIp("127.0.0.1");
  to.port = ntohs(a.sin_port);

  const sock::Fd fd = sock::openUdp(sock::Family::V4);
  ASSERT_GE(fd, 0);
  uint8_t buf[64] = {};
  // Non-blocking: nothing has arrived, so recvFrom would block (and binds nothing yet).
  EXPECT_LT(sock::recvFrom(fd, buf, sizeof buf, nullptr), 0);
  EXPECT_TRUE(sock::wouldBlock(sock::lastError()));
  // Datagrams keep their boundaries both ways.
  EXPECT_EQ(sock::sendTo(fd, "ping", 4, to), 4);
  EXPECT_EQ(sock::sendTo(fd, "!", 1, to), 1);
  sockaddr_in from{};
  len = sizeof from;
  char in[16] = {};
  ASSERT_EQ(::recvfrom(peer, in, sizeof in, 0, reinterpret_cast<sockaddr*>(&from), &len), 4);
  EXPECT_EQ(std::string(in, 4), "ping");
  ASSERT_EQ(::recvfrom(peer, in, sizeof in, 0, reinterpret_cast<sockaddr*>(&from), &len), 1);
  ASSERT_EQ(::sendto(peer, "pong", 4, 0, reinterpret_cast<sockaddr*>(&from), len), 4);
  sock::PollFd p{fd, sock::kReadable, 0};
  ASSERT_EQ(sock::poll(&p, 1, 2000), 1);
  sock::Address src;
  EXPECT_EQ(sock::recvFrom(fd, buf, sizeof buf, &src), 4);
  EXPECT_EQ(std::string(reinterpret_cast<char*>(buf), 4), "pong");
  EXPECT_EQ(src.family, sock::Family::V4);
  EXPECT_EQ(src.ip[0], 127);
  EXPECT_EQ(src.port, to.port);
  // A zero-length datagram is a datagram.
  EXPECT_EQ(sock::sendTo(fd, buf, 0, to), 0);
  EXPECT_EQ(::recvfrom(peer, in, sizeof in, 0, nullptr, nullptr), 0);
  sock::close(fd);
  nettest::closeSock(peer);
}
