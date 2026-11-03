#pragma once
// The spellings the test servers need on POSIX and Winsock alike. The test
// servers are blocking by design (a thread per connection, blocking accept,
// recv and send), so they use plain sockets, not the library's non-blocking
// layer (net/sockets.h) - only these differences:
//   - Winsock must be started (sock::startup) and closes with closesocket;
//   - recv/send/setsockopt take char pointers;
//   - shutdown() of a listening socket does not wake a blocked accept() on
//     Windows: stopListening() closes it there instead.
#include <cstring>
#include <optional>

#include "net/sockets.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#ifndef SHUT_RDWR
#define SHUT_RDWR SD_BOTH
#endif
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace nettest {

inline void closeSock(int fd) {
  if (fd < 0) return;
#ifdef _WIN32
  ::closesocket(static_cast<SOCKET>(static_cast<unsigned>(fd)));
#else
  ::close(fd);
#endif
}

// Ends a blocking accept() on `fd` from another thread; `fd` is -1 after it
// when that took closing it.
inline void stopListening(int& fd) {
#ifdef _WIN32
  closeSock(fd);
  fd = -1;
#else
  ::shutdown(fd, SHUT_RDWR);
#endif
}

inline long recvSome(int fd, void* buf, size_t len) {
#ifdef _WIN32
  return ::recv(static_cast<SOCKET>(static_cast<unsigned>(fd)), static_cast<char*>(buf), static_cast<int>(len), 0);
#else
  return ::recv(fd, buf, len, 0);
#endif
}

inline long sendSome(int fd, const void* buf, size_t len) {
#ifdef _WIN32
  return ::send(static_cast<SOCKET>(static_cast<unsigned>(fd)), static_cast<const char*>(buf), static_cast<int>(len),
                0);
#else
  return ::send(fd, buf, len, MSG_NOSIGNAL);
#endif
}

// Blocking poll over plain sockets (WSAPoll's connect bug does not touch
// these: they are connected or listening already).
#ifdef _WIN32
using PollFd = WSAPOLLFD;
inline int pollSocks(PollFd* p, int n, int timeoutMs) { return ::WSAPoll(p, static_cast<ULONG>(n), timeoutMs); }
inline PollFd pollIn(int fd) { return PollFd{static_cast<SOCKET>(static_cast<unsigned>(fd)), POLLIN, 0}; }
#else
using PollFd = pollfd;
inline int pollSocks(PollFd* p, int n, int timeoutMs) { return ::poll(p, static_cast<nfds_t>(n), timeoutMs); }
inline PollFd pollIn(int fd) { return PollFd{fd, POLLIN, 0}; }
#endif

// A non-blocking UDP socket on 127.0.0.1, any port (written to `port`); -1 on failure.
inline int udpLoopback(uint16_t& port) {
  wa::net::sock::startup();
  const int fd = static_cast<int>(::socket(AF_INET, SOCK_DGRAM, 0));
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t len = sizeof a;
  if (fd < 0 || ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 ||
      ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
    closeSock(fd);
    return -1;
  }
#ifdef _WIN32
  u_long on = 1;
  ::ioctlsocket(static_cast<SOCKET>(static_cast<unsigned>(fd)), FIONBIO, &on);
#else
  ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
#endif
  port = ntohs(a.sin_port);
  return fd;
}

// The IPv4 sender of the next datagram on `fd`, left queued; waits up to timeoutMs.
inline std::optional<wa::net::sock::Address> peekSource(int fd, int timeoutMs) {
  PollFd p = pollIn(fd);
  if (pollSocks(&p, 1, timeoutMs) != 1) return std::nullopt;
  thread_local static char buf[65536];  // peeked twice at once by the two-client relay test
  sockaddr_in from{};
  socklen_t len = sizeof from;
#ifdef _WIN32
  const auto s = static_cast<SOCKET>(static_cast<unsigned>(fd));
#else
  const int s = fd;
#endif
  if (::recvfrom(s, buf, sizeof buf, MSG_PEEK, reinterpret_cast<sockaddr*>(&from), &len) < 0) return std::nullopt;
  wa::net::sock::Address a;
  std::memcpy(a.ip, &from.sin_addr, 4);
  a.port = ntohs(from.sin_port);
  return a;
}

}  // namespace nettest
