#include "net/sockets.h"

#include <cerrno>
#include <cstring>
#include <mutex>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <unistd.h>
#endif

namespace wa::net::sock {

#ifdef _WIN32

namespace {
SOCKET raw(Fd fd) { return static_cast<SOCKET>(static_cast<unsigned int>(fd)); }
Fd fdOf(SOCKET s) { return s == INVALID_SOCKET ? -1 : static_cast<Fd>(s); }
void nonBlocking(SOCKET s) {
  u_long on = 1;
  ::ioctlsocket(s, FIONBIO, &on);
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

Fd open(int family, int type, int protocol) noexcept {
  startup();
  const SOCKET s = ::WSASocketW(family, type, protocol, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
  if (s == INVALID_SOCKET) return -1;
  nonBlocking(s);
  return fdOf(s);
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
  int watched = 0;
  for (int i = 0; i < n; ++i) {
    fds[i].revents = 0;
    if (fds[i].fd < 0) continue;
    const SOCKET s = raw(fds[i].fd);
    if (fds[i].events & kReadable) FD_SET(s, &r);
    if (fds[i].events & kWritable) {
      FD_SET(s, &w);
      FD_SET(s, &e);  // a failed non-blocking connect is reported here only
    }
    ++watched;
  }
  if (watched == 0) {  // select() refuses empty sets; poll() just sleeps
    if (timeoutMs > 0) ::Sleep(static_cast<DWORD>(timeoutMs));
    return 0;
  }
  timeval tv{timeoutMs / 1000, (timeoutMs % 1000) * 1000};
  const int rc = ::select(0, &r, &w, &e, timeoutMs < 0 ? nullptr : &tv);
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

Fd listenLoopback(uint16_t& port) noexcept {
  const Fd l = open(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (l < 0) return -1;
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int len = sizeof a;
  if (::bind(raw(l), reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(raw(l), 16) != 0 ||
      ::getsockname(raw(l), reinterpret_cast<sockaddr*>(&a), &len) != 0) {
    close(l);
    return -1;
  }
  port = ntohs(a.sin_port);
  return l;
}

Fd accept(Fd listener) noexcept {
  const SOCKET s = ::accept(raw(listener), nullptr, nullptr);
  if (s == INVALID_SOCKET) return -1;
  nonBlocking(s);
  return fdOf(s);
}

bool wakePair(Fd& readEnd, Fd& writeEnd) noexcept {
  uint16_t port = 0;
  const Fd l = listenLoopback(port);
  if (l < 0) return false;
  const Fd c = open(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = htons(port);
  if (c < 0 || (::connect(raw(c), reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 && !connectPending(lastError()))) {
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
    else
      close(got);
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
  while (recv(readEnd, drain, sizeof drain) > 0) {
  }
}

#else  // POSIX: what net.cpp, ws_client.cpp and http.cpp did inline before

namespace {
void nonBlocking(int fd) {
  ::fcntl(fd, F_SETFD, FD_CLOEXEC);
  ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
}
}  // namespace

void startup() {}
int lastError() noexcept { return errno; }
bool interrupted(int err) noexcept { return err == EINTR; }
bool wouldBlock(int err) noexcept { return err == EAGAIN || err == EWOULDBLOCK; }
bool connectPending(int err) noexcept { return err == EINPROGRESS; }
std::string errorText(int err) { return std::strerror(err); }

Fd open(int family, int type, int protocol) noexcept {
  const int fd = ::socket(family, type, protocol);
  if (fd < 0) return -1;
  nonBlocking(fd);
#ifdef SO_NOSIGPIPE
  const int on = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
  return fd;
}

void close(Fd fd) noexcept {
  if (fd >= 0) ::close(fd);
}

long recv(Fd fd, void* buf, size_t len) noexcept { return ::recv(fd, buf, len, 0); }

long send(Fd fd, const void* buf, size_t len) noexcept {
#ifdef MSG_NOSIGNAL
  return ::send(fd, buf, len, MSG_NOSIGNAL);  // a closed peer must not kill us with SIGPIPE
#else
  return ::send(fd, buf, len, 0);  // SO_NOSIGPIPE is set on the socket instead
#endif
}

int socketError(Fd fd) noexcept {
  int err = 0;
  socklen_t len = sizeof err;
  ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
  return err;
}

void setNoDelay(Fd fd) noexcept {
  const int one = 1;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

int poll(PollFd* fds, int n, int timeoutMs) noexcept {
  pollfd p[8];
  if (n > 8) return -1;
  for (int i = 0; i < n; ++i) {
    p[i].fd = fds[i].fd;
    p[i].events = static_cast<short>(((fds[i].events & kReadable) ? POLLIN : 0) |
                                     ((fds[i].events & kWritable) ? POLLOUT : 0));
    p[i].revents = 0;
  }
  const int rc = ::poll(p, static_cast<nfds_t>(n), timeoutMs);
  for (int i = 0; i < n; ++i) {
    fds[i].revents = 0;
    if (rc <= 0) continue;
    if (p[i].revents & POLLIN) fds[i].revents |= kReadable;
    if (p[i].revents & POLLOUT) fds[i].revents |= kWritable;
    if (p[i].revents & (POLLERR | POLLHUP | POLLNVAL)) fds[i].revents |= kError;
  }
  return rc;
}

Fd listenLoopback(uint16_t& port) noexcept {
  const int l = open(AF_INET, SOCK_STREAM, 0);
  if (l < 0) return -1;
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t len = sizeof a;
  if (::bind(l, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(l, 16) != 0 ||
      ::getsockname(l, reinterpret_cast<sockaddr*>(&a), &len) != 0) {
    close(l);
    return -1;
  }
  port = ntohs(a.sin_port);
  return l;
}

Fd accept(Fd listener) noexcept {
  const int s = ::accept(listener, nullptr, nullptr);
  if (s >= 0) nonBlocking(s);
  return s;
}

bool wakePair(Fd& readEnd, Fd& writeEnd) noexcept {
  int p[2];
  if (::pipe(p) != 0) return false;
  for (int fd : p) nonBlocking(fd);
  readEnd = p[0];
  writeEnd = p[1];
  return true;
}

void wakeSignal(Fd writeEnd) noexcept {
  const uint8_t b = 1;
  [[maybe_unused]] const ssize_t n = ::write(writeEnd, &b, 1);  // full pipe = already woken
}

void wakeDrain(Fd readEnd) noexcept {
  uint8_t drain[64];
  while (::read(readEnd, drain, sizeof drain) > 0) {
  }
}

#endif

}  // namespace wa::net::sock
