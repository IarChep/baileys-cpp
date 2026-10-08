// The portable socket layer (net/sockets.h): what the rest of the library
// relies on from it, on every platform. The connect case runs first in a fresh
// process, so it also proves Winsock is started without anyone asking.
#include <gtest/gtest.h>

#include <chrono>
#include <string>

#include "net/net.h"
#include "net/sockets.h"

using namespace wa::net;

TEST(Sockets, ConnectToClosedPortFailsFast) {
  // Find a port nobody listens on: listen, note it, close.
  uint16_t port = 0;
  const sock::Fd l = sock::listenLoopback(port);
  ASSERT_GE(l, 0);
  sock::close(l);
  // A refusal, not the deadline: Windows itself retries a refused SYN twice,
  // ~0.5 s apart, so "fast" is well under the 10 s deadline, not instant. On
  // NT 6.3 a WSAPoll-based wait would never see the refusal and time out.
  const auto t0 = std::chrono::steady_clock::now();
  std::string what;
  try {
    (void)connect("127.0.0.1", port, false, ConnectOptions{}, deadlineIn(10000));
  } catch (const NetError& e) {
    what = e.what();
  }
  EXPECT_FALSE(what.empty());
  EXPECT_EQ(what.find("timed out"), std::string::npos) << what;
  EXPECT_LT(std::chrono::steady_clock::now() - t0, std::chrono::seconds(5));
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
  const sock::Fd l = sock::listenLoopback(port);
  ASSERT_GE(l, 0);
  auto client = connect("127.0.0.1", port, false, ConnectOptions{}, deadlineIn(2000));
  sock::PollFd pl{l, sock::kReadable, 0};
  ASSERT_EQ(sock::poll(&pl, 1, 2000), 1);
  const sock::Fd s = sock::accept(l);
  ASSERT_GE(s, 0);
  const uint8_t hello[] = {'h', 'i'};
  writeAll(*client, hello, deadlineIn(2000));
  sock::PollFd ps{s, sock::kReadable, 0};
  ASSERT_EQ(sock::poll(&ps, 1, 2000), 1);
  char buf[8] = {};
  EXPECT_EQ(sock::recv(s, buf, sizeof buf), 2);
  EXPECT_EQ(std::string(buf, 2), "hi");
  sock::close(s);
  sock::close(l);
}
