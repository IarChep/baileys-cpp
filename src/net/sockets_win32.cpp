// The Winsock 2 socket backend (net/sockets.h), written for the WP8.1 port
// (NT 6.3) and good for any Windows since:
//   - a socket is held as an int: Winsock's SOCKET is a UINT_PTR, but its
//     values are small handles, and INVALID_SOCKET converts to -1;
//   - poll() is select(), not WSAPoll: on NT 6.3 WSAPoll never reports a failed
//     non-blocking connect (fixed in Windows 10 2004), so a refused connect
//     would wait out its whole deadline. select() reports it in exceptfds,
//     which poll() returns as kError; an empty set is passed as nullptr, which
//     the WP8.1 emulator's Winsock provider needs;
//   - the wake pair is a connected loopback TCP pair: select() only waits on
//     sockets, so a pipe cannot be one;
//   - Winsock is started once, on first use (startup()), never by the caller.
#include <winsock2.h>
#include <ws2tcpip.h>
// after winsock2.h, which keeps windows.h from pulling in the old winsock.h
#include <windows.h>
#ifndef SIO_UDP_CONNRESET  // mstcpip.h; not in every MinGW
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

#include <cstring>
#include <mutex>

#include "net/net.h"
#include "net/sockets.h"

namespace wa::net::sock {

namespace {

SOCKET raw(Fd fd) { return static_cast<SOCKET>(static_cast<unsigned int>(fd)); }
Fd fdOf(SOCKET s) { return s == INVALID_SOCKET ? -1 : static_cast<Fd>(s); }

void nonBlocking(SOCKET s) {
  u_long on = 1;
  ::ioctlsocket(s, FIONBIO, &on);
}

int familyOf(Family f) { return f == Family::V4 ? AF_INET : f == Family::V6 ? AF_INET6 : AF_UNSPEC; }

Address fromSockaddr(const sockaddr* sa) {
  Address a;
  if (sa->sa_family == AF_INET6) {
    const auto* s6 = reinterpret_cast<const sockaddr_in6*>(sa);
    a.family = Family::V6;
    std::memcpy(a.ip, &s6->sin6_addr, 16);
    a.port = ntohs(s6->sin6_port);
  } else {
    const auto* s4 = reinterpret_cast<const sockaddr_in*>(sa);
    std::memcpy(a.ip, &s4->sin_addr, 4);
    a.port = ntohs(s4->sin_port);
  }
  return a;
}

int toSockaddr(const Address& to, sockaddr_storage& ss) {
  ss = {};
  if (to.family == Family::V6) {
    auto* s6 = reinterpret_cast<sockaddr_in6*>(&ss);
    s6->sin6_family = AF_INET6;
    std::memcpy(&s6->sin6_addr, to.ip, 16);
    s6->sin6_port = htons(to.port);
    return sizeof *s6;
  }
  auto* s4 = reinterpret_cast<sockaddr_in*>(&ss);
  s4->sin_family = AF_INET;
  std::memcpy(&s4->sin_addr, to.ip, 4);
  s4->sin_port = htons(to.port);
  return sizeof *s4;
}

sockaddr_in loopback(uint16_t port) {
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = htons(port);
  return a;
}

// A non-blocking listener on 127.0.0.1, any port (written to `port`).
Fd listenLoopback(uint16_t& port) noexcept {
  const Fd l = open(Family::V4);
  if (l < 0) return -1;
  sockaddr_in a = loopback(0);
  int len = sizeof a;
  if (::bind(raw(l), reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(raw(l), 16) != 0 ||
      ::getsockname(raw(l), reinterpret_cast<sockaddr*>(&a), &len) != 0) {
    close(l);
    return -1;
  }
  port = ntohs(a.sin_port);
  return l;
}

Fd accept(Fd listener) noexcept {  // non-blocking; -1 when none is waiting
  const SOCKET s = ::accept(raw(listener), nullptr, nullptr);
  if (s == INVALID_SOCKET) return -1;
  nonBlocking(s);
  return fdOf(s);
}

}  // namespace

void startup() {
  static std::once_flag once;
  std::call_once(once, [] {
    WSADATA d;
    ::WSAStartup(MAKEWORD(2, 2), &d);
  });
}

int lastError() noexcept { return ::WSAGetLastError(); }
bool interrupted(int err) noexcept { return err == WSAEINTR; }
bool wouldBlock(int err) noexcept { return err == WSAEWOULDBLOCK; }
bool connectPending(int err) noexcept { return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS; }

std::string errorText(int err) {
  char buf[256] = {};
  const DWORD n = ::FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr,
                                   static_cast<DWORD>(err), 0, buf, sizeof buf, nullptr);
  std::string s(buf, n);
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '.')) s.pop_back();
  return (s.empty() ? std::string("socket error") : s) + " (" + std::to_string(err) + ")";
}

std::vector<Address> resolve(const std::string& host, uint16_t port, Family family) {
  startup();
  addrinfo hints{};
  hints.ai_family = familyOf(family);
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* list = nullptr;
  const int rc = ::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &list);
  std::vector<Address> out;
  for (const addrinfo* a = rc == 0 ? list : nullptr; a; a = a->ai_next)
    if (a->ai_family == AF_INET || a->ai_family == AF_INET6) out.push_back(fromSockaddr(a->ai_addr));
  if (list) ::freeaddrinfo(list);
  if (out.empty()) throw NetError("cannot resolve " + host + ": " + (rc ? errorText(rc) : "no address"));
  return out;
}

std::optional<Address> parseIp(const std::string& text) noexcept {
  Address a;
  if (::inet_pton(AF_INET, text.c_str(), a.ip) == 1) return a;
  a.family = Family::V6;
  if (::inet_pton(AF_INET6, text.c_str(), a.ip) == 1) return a;
  return std::nullopt;
}

Fd open(Family family) noexcept {
  startup();
  const SOCKET s = ::WSASocketW(familyOf(family), SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
  if (s == INVALID_SOCKET) return -1;
  nonBlocking(s);
  return fdOf(s);
}

int connect(Fd fd, const Address& to) noexcept {
  sockaddr_storage ss;
  const int len = toSockaddr(to, ss);
  return ::connect(raw(fd), reinterpret_cast<const sockaddr*>(&ss), len) == 0 ? 0 : ::WSAGetLastError();
}

void close(Fd fd) noexcept {
  if (fd >= 0) ::closesocket(raw(fd));
}

long recv(Fd fd, void* buf, size_t len) noexcept {
  return ::recv(raw(fd), static_cast<char*>(buf), static_cast<int>(len), 0);
}

long send(Fd fd, const void* buf, size_t len) noexcept {
  return ::send(raw(fd), static_cast<const char*>(buf), static_cast<int>(len), 0);  // no SIGPIPE on Windows
}

Fd openUdp(Family family) noexcept {
  startup();
  const SOCKET s = ::WSASocketW(familyOf(family), SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
                                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
  if (s == INVALID_SOCKET) return -1;
  nonBlocking(s);
  // Otherwise an ICMP port-unreachable for an earlier sendto() fails the next
  // recvfrom() with WSAECONNRESET, which POSIX never reports on an unconnected socket.
  BOOL off = FALSE;
  DWORD unused = 0;
  ::WSAIoctl(s, SIO_UDP_CONNRESET, &off, sizeof off, nullptr, 0, &unused, nullptr, nullptr);
  return fdOf(s);
}

long sendTo(Fd fd, const void* buf, size_t len, const Address& to) noexcept {
  sockaddr_storage ss;
  const int sl = toSockaddr(to, ss);
  return ::sendto(raw(fd), static_cast<const char*>(buf), static_cast<int>(len), 0,
                  reinterpret_cast<const sockaddr*>(&ss), sl);
}

long recvFrom(Fd fd, void* buf, size_t len, Address* from) noexcept {
  sockaddr_storage ss{};
  int sl = sizeof ss;
  const long n =
      ::recvfrom(raw(fd), static_cast<char*>(buf), static_cast<int>(len), 0, reinterpret_cast<sockaddr*>(&ss), &sl);
  if (n >= 0 && from) *from = fromSockaddr(reinterpret_cast<const sockaddr*>(&ss));
  return n;
}

int socketError(Fd fd) noexcept {
  int err = 0;
  int len = sizeof err;
  ::getsockopt(raw(fd), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len);
  return err;
}

void setNoDelay(Fd fd) noexcept {
  const BOOL one = TRUE;
  ::setsockopt(raw(fd), IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof one);
}

int poll(PollFd* fds, int n, int timeoutMs) noexcept {
  fd_set r, w, e;
  FD_ZERO(&r);
  FD_ZERO(&w);
  FD_ZERO(&e);
  int reading = 0, writing = 0;
  for (int i = 0; i < n; ++i) {
    fds[i].revents = 0;
    if (fds[i].fd < 0) continue;
    const SOCKET s = raw(fds[i].fd);
    if (fds[i].events & kReadable) {
      FD_SET(s, &r);
      ++reading;
    }
    if (fds[i].events & kWritable) {
      FD_SET(s, &w);
      FD_SET(s, &e);  // a failed non-blocking connect is reported here only
      ++writing;
    }
  }
  if (reading + writing == 0) {  // select() refuses empty sets; poll() just sleeps
    if (timeoutMs > 0) ::Sleep(static_cast<DWORD>(timeoutMs));
    return 0;
  }
  timeval tv{timeoutMs / 1000, (timeoutMs % 1000) * 1000};
  // An empty set goes as nullptr: the WP8.1 emulator's Winsock provider
  // (XdeWSP.dll) answers WSAEINVAL to an empty fd_set that is not null.
  const int rc = ::select(0, reading ? &r : nullptr, writing ? &w : nullptr, writing ? &e : nullptr,
                          timeoutMs < 0 ? nullptr : &tv);
  if (rc <= 0) return rc;
  int ready = 0;
  for (int i = 0; i < n; ++i) {
    if (fds[i].fd < 0) continue;
    const SOCKET s = raw(fds[i].fd);
    if (FD_ISSET(s, &r)) fds[i].revents |= kReadable;
    if (FD_ISSET(s, &w)) fds[i].revents |= kWritable;
    if (FD_ISSET(s, &e)) fds[i].revents |= kError;
    if (fds[i].revents) ++ready;
  }
  return ready;
}

bool wakePair(Fd& readEnd, Fd& writeEnd) noexcept {
  uint16_t port = 0;
  const Fd l = listenLoopback(port);
  if (l < 0) return false;
  const Fd c = open(Family::V4);
  const sockaddr_in a = loopback(port);
  if (c < 0 ||
      (::connect(raw(c), reinterpret_cast<const sockaddr*>(&a), sizeof a) != 0 && !connectPending(lastError()))) {
    close(c);
    close(l);
    return false;
  }
  // The listener is reachable by anyone on the machine until it closes: take
  // only the connection that comes from our own end.
  sockaddr_in mine{};
  int len = sizeof mine;
  ::getsockname(raw(c), reinterpret_cast<sockaddr*>(&mine), &len);
  Fd s = -1;
  for (int tries = 0; tries < 50 && s < 0; ++tries) {
    PollFd p{l, kReadable, 0};
    if (poll(&p, 1, 100) <= 0) continue;
    const Fd got = accept(l);
    sockaddr_in peer{};
    int plen = sizeof peer;
    if (got >= 0 && ::getpeername(raw(got), reinterpret_cast<sockaddr*>(&peer), &plen) == 0 &&
        peer.sin_port == mine.sin_port)
      s = got;
    else close(got);
  }
  close(l);
  if (s < 0) {
    close(c);
    return false;
  }
  setNoDelay(c);
  readEnd = s;
  writeEnd = c;
  return true;
}

void wakeSignal(Fd writeEnd) noexcept {
  const char b = 1;
  (void)send(writeEnd, &b, 1);  // a full buffer = already woken
}

void wakeDrain(Fd readEnd) noexcept {
  char drain[64];
  while (recv(readEnd, drain, sizeof drain) > 0) {}
}

}  // namespace wa::net::sock
