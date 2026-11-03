// The POSIX socket backend (net/sockets.h): BSD sockets and poll(), for
// Linux, Android, macOS and the BSDs.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "net/net.h"
#include "net/sockets.h"

namespace wa::net::sock {

namespace {

void nonBlocking(int fd) {
  ::fcntl(fd, F_SETFD, FD_CLOEXEC);
  ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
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

socklen_t toSockaddr(const Address& to, sockaddr_storage& ss) {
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

}  // namespace

void startup() {}
int lastError() noexcept { return errno; }
bool interrupted(int err) noexcept { return err == EINTR; }
bool wouldBlock(int err) noexcept { return err == EAGAIN || err == EWOULDBLOCK; }
bool connectPending(int err) noexcept { return err == EINPROGRESS; }
std::string errorText(int err) { return std::strerror(err); }

Result<std::vector<Address>> resolve(const std::string& host, uint16_t port, Family family) {
  addrinfo hints{};
  hints.ai_family = familyOf(family);
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* list = nullptr;
  const int rc = ::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &list);
  std::vector<Address> out;
  for (const addrinfo* a = rc == 0 ? list : nullptr; a; a = a->ai_next)
    if (a->ai_family == AF_INET || a->ai_family == AF_INET6) out.push_back(fromSockaddr(a->ai_addr));
  if (list) ::freeaddrinfo(list);
  if (out.empty()) return netError("cannot resolve " + host + ": " + (rc ? gai_strerror(rc) : "no address"));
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
  const int fd = ::socket(familyOf(family), SOCK_STREAM, 0);
  if (fd < 0) return -1;
  nonBlocking(fd);
#ifdef SO_NOSIGPIPE
  const int on = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
  return fd;
}

int connect(Fd fd, const Address& to) noexcept {
  sockaddr_storage ss;
  const socklen_t len = toSockaddr(to, ss);
  return ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), len) == 0 ? 0 : errno;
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

Fd openUdp(Family family) noexcept {
  const int fd = ::socket(familyOf(family), SOCK_DGRAM, 0);
  if (fd >= 0) nonBlocking(fd);
  return fd;
}

long sendTo(Fd fd, const void* buf, size_t len, const Address& to) noexcept {
  sockaddr_storage ss;
  const socklen_t sl = toSockaddr(to, ss);
  return ::sendto(fd, buf, len, 0, reinterpret_cast<const sockaddr*>(&ss), sl);
}

long recvFrom(Fd fd, void* buf, size_t len, Address* from) noexcept {
  sockaddr_storage ss{};
  socklen_t sl = sizeof ss;
  const long n = ::recvfrom(fd, buf, len, 0, reinterpret_cast<sockaddr*>(&ss), &sl);
  if (n >= 0 && from) *from = fromSockaddr(reinterpret_cast<const sockaddr*>(&ss));
  return n;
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
    p[i].events =
        static_cast<short>(((fds[i].events & kReadable) ? POLLIN : 0) | ((fds[i].events & kWritable) ? POLLOUT : 0));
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
  while (::read(readEnd, drain, sizeof drain) > 0) {}
}

}  // namespace wa::net::sock
