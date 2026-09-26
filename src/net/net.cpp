#include "net/net.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <vector>

#include "common.h"

namespace wa::net {

namespace {

std::string lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

std::string percentDecode(const std::string& s) {
  std::string out;
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size() && std::isxdigit(static_cast<unsigned char>(s[i + 1])) &&
        std::isxdigit(static_cast<unsigned char>(s[i + 2]))) {
      out += static_cast<char>(*parseUint(std::string_view(s).substr(i + 1, 2), 16));  // two hex digits, checked
      i += 2;
    } else {
      out += s[i];
    }
  }
  return out;
}

uint16_t defaultPort(const std::string& scheme) {
  if (scheme == "http" || scheme == "ws") return 80;
  if (scheme == "https" || scheme == "wss") return 443;
  if (scheme.rfind("socks", 0) == 0) return 1080;
  return 0;
}

std::string errnoText(int err) { return std::strerror(err); }

}  // namespace

Url parseUrl(const std::string& url) {
  Url u;
  const size_t sep = url.find("://");
  if (sep == std::string::npos || sep == 0) throw NetError("invalid URL (no scheme): " + url);
  u.scheme = lower(url.substr(0, sep));
  const size_t authStart = sep + 3;
  size_t authEnd = url.find_first_of("/?#", authStart);
  if (authEnd == std::string::npos) authEnd = url.size();
  std::string authority = url.substr(authStart, authEnd - authStart);
  if (const size_t at = authority.rfind('@'); at != std::string::npos) {
    const std::string userinfo = authority.substr(0, at);
    authority = authority.substr(at + 1);
    const size_t colon = userinfo.find(':');
    u.user = percentDecode(userinfo.substr(0, colon));
    if (colon != std::string::npos) u.password = percentDecode(userinfo.substr(colon + 1));
  }
  std::string portStr;
  if (!authority.empty() && authority[0] == '[') {
    const size_t close = authority.find(']');
    if (close == std::string::npos) throw NetError("invalid URL (IPv6 host): " + url);
    u.host = authority.substr(1, close - 1);
    if (close + 1 < authority.size()) {
      if (authority[close + 1] != ':') throw NetError("invalid URL (host): " + url);
      portStr = authority.substr(close + 2);
    }
  } else {
    const size_t colon = authority.rfind(':');
    u.host = authority.substr(0, colon);
    if (colon != std::string::npos) portStr = authority.substr(colon + 1);
  }
  if (u.host.empty()) throw NetError("invalid URL (no host): " + url);
  if (!portStr.empty()) {
    const auto port = parseUint(portStr);
    if (!std::all_of(portStr.begin(), portStr.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)); }) ||
        !port || *port > 65535 || *port == 0)
      throw NetError("invalid URL (port): " + url);
    u.port = static_cast<uint16_t>(*port);
  } else {
    u.port = defaultPort(u.scheme);
    if (!u.port) throw NetError("invalid URL (no port for scheme " + u.scheme + "): " + url);
  }
  std::string rest = url.substr(authEnd);
  if (const size_t hash = rest.find('#'); hash != std::string::npos) rest.resize(hash);
  if (rest.empty()) rest = "/";
  else if (rest[0] == '?') rest = "/" + rest;
  u.target = rest;
  return u;
}

std::string hostHeader(const Url& url) {
  std::string h = url.host.find(':') != std::string::npos ? "[" + url.host + "]" : url.host;
  if (url.port != defaultPort(url.scheme)) h += ":" + std::to_string(url.port);
  return h;
}

namespace {
thread_local int tCancelFd = -1;
}

CancelScope::CancelScope(int fd) noexcept : prev_(tCancelFd) { tCancelFd = fd; }
CancelScope::~CancelScope() { tCancelFd = prev_; }

bool waitFd(int fd, bool forWrite, Deadline deadline) {
  for (;;) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    if (left <= 0) return false;
    pollfd p[2] = {{fd, static_cast<short>(forWrite ? POLLOUT : POLLIN), 0}, {tCancelFd, POLLIN, 0}};
    const int rc = ::poll(p, tCancelFd >= 0 ? 2 : 1, static_cast<int>(std::min<long long>(left, 1 << 30)));
    if (rc > 0) {
      if (tCancelFd >= 0 && p[1].revents) throw NetError("cancelled");
      return true;  // ready, or an error/hang-up the next call reports
    }
    if (rc < 0 && errno != EINTR) throw NetError("poll failed: " + errnoText(errno));
  }
}

size_t readSome(Stream& s, std::span<uint8_t> buf, Deadline deadline) {
  for (;;) {
    const IoResult r = s.read(buf);
    switch (r.status) {
      case Io::Ok:
        return r.n;
      case Io::Eof:
        return 0;
      case Io::WantRead:
        if (!s.hasPending() && !waitFd(s.fd(), false, deadline)) throw NetError("read timed out");
        break;
      case Io::WantWrite:
        if (!waitFd(s.fd(), true, deadline)) throw NetError("read timed out");
        break;
    }
  }
}

void writeAll(Stream& s, std::span<const uint8_t> data, Deadline deadline) {
  size_t off = 0;
  while (off < data.size()) {
    const IoResult r = s.write(data.subspan(off));
    switch (r.status) {
      case Io::Ok:
        off += r.n;
        break;
      case Io::Eof:
        throw NetError("connection closed while writing");
      case Io::WantWrite:
        if (!waitFd(s.fd(), true, deadline)) throw NetError("write timed out");
        break;
      case Io::WantRead:
        if (!s.hasPending() && !waitFd(s.fd(), false, deadline)) throw NetError("write timed out");
        break;
    }
  }
}

std::string resolveTlsCaFile(const std::string& configured) {
  if (!configured.empty()) return configured;
  static const char* kBundles[] = {
      "/etc/ssl/certs/ca-certificates.crt",                 // Debian/Ubuntu/Alpine/Arch
      "/etc/pki/tls/certs/ca-bundle.crt",                   // Fedora/RHEL
      "/etc/ssl/ca-bundle.pem",                             // openSUSE
      "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",  // CentOS/RHEL 7+
      "/etc/ssl/cert.pem",                                  // macOS/BSD/Alpine
  };
  for (const char* path : kBundles) {
    if (std::filesystem::exists(path)) return path;
  }
  throw NetError("no TLS CA bundle found: set Config::tlsCaFile to a PEM file or PEM text");
}

// ------------------------------------------------------------------- TCP

namespace {

class TcpStream final : public Stream {
 public:
  explicit TcpStream(int fd) : fd_(fd) {}
  ~TcpStream() override { ::close(fd_); }
  TcpStream(const TcpStream&) = delete;
  TcpStream& operator=(const TcpStream&) = delete;

  IoResult read(std::span<uint8_t> buf) override {
    for (;;) {
      const ssize_t n = ::recv(fd_, buf.data(), buf.size(), 0);
      if (n > 0) return {static_cast<size_t>(n), Io::Ok};
      if (n == 0) return {0, Io::Eof};
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) return {0, Io::WantRead};
      throw NetError("recv failed: " + errnoText(errno));
    }
  }

  IoResult write(std::span<const uint8_t> data) override {
#ifdef MSG_NOSIGNAL
    constexpr int kFlags = MSG_NOSIGNAL;  // a closed peer must not kill us with SIGPIPE
#else
    constexpr int kFlags = 0;  // SO_NOSIGPIPE is set on the socket instead
#endif
    for (;;) {
      const ssize_t n = ::send(fd_, data.data(), data.size(), kFlags);
      if (n >= 0) return {static_cast<size_t>(n), Io::Ok};
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) return {0, Io::WantWrite};
      throw NetError("send failed: " + errnoText(errno));
    }
  }

  int fd() const noexcept override { return fd_; }

 private:
  int fd_;
};

struct AddrInfo {
  addrinfo* list = nullptr;
  AddrInfo() = default;
  ~AddrInfo() {
    if (list) freeaddrinfo(list);
  }
  AddrInfo(const AddrInfo&) = delete;
  AddrInfo& operator=(const AddrInfo&) = delete;
};

void resolve(const std::string& host, uint16_t port, int family, AddrInfo& out) {
  addrinfo hints{};
  hints.ai_family = family;
  hints.ai_socktype = SOCK_STREAM;
  const int rc = getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &out.list);
  if (rc != 0 || !out.list) throw NetError("cannot resolve " + host + ": " + gai_strerror(rc));
}

std::unique_ptr<Stream> tcpConnect(const std::string& host, uint16_t port, Deadline deadline) {
  AddrInfo ai;
  resolve(host, port, AF_UNSPEC, ai);
  std::string lastError = "no address";
  for (addrinfo* a = ai.list; a; a = a->ai_next) {
    const int fd = ::socket(a->ai_family, a->ai_socktype, a->ai_protocol);
    if (fd < 0) {
      lastError = errnoText(errno);
      continue;
    }
    ::fcntl(fd, F_SETFD, FD_CLOEXEC);
    ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
#ifdef SO_NOSIGPIPE
    const int on = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
    int rc = ::connect(fd, a->ai_addr, a->ai_addrlen);
    if (rc < 0 && errno == EINPROGRESS) {
      if (!waitFd(fd, true, deadline)) {
        ::close(fd);
        throw NetError("connecting to " + host + ":" + std::to_string(port) + " timed out");
      }
      int err = 0;
      socklen_t errLen = sizeof err;
      ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errLen);
      rc = err ? -1 : 0;
      errno = err;
    }
    if (rc == 0) {
      const int one = 1;
      ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
      return std::make_unique<TcpStream>(fd);
    }
    lastError = errnoText(errno);
    ::close(fd);
  }
  throw NetError("cannot connect to " + host + ":" + std::to_string(port) + ": " + lastError);
}

// ---------------------------------------------------------------- proxies

void readExact(Stream& s, uint8_t* buf, size_t len, Deadline deadline) {
  size_t off = 0;
  while (off < len) {
    const size_t n = readSome(s, {buf + off, len - off}, deadline);
    if (n == 0) throw NetError("proxy closed the connection");
    off += n;
  }
}

std::string authority(const std::string& host, uint16_t port) {
  return (host.find(':') != std::string::npos ? "[" + host + "]" : host) + ":" + std::to_string(port);
}

// HTTP CONNECT tunnel (what Node's https-proxy-agent does).
void httpConnect(Stream& s, const Url& proxy, const std::string& host, uint16_t port, Deadline deadline) {
  const std::string target = authority(host, port);
  std::string req = "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n";
  if (!proxy.user.empty() || !proxy.password.empty()) {
    const std::string cred = proxy.user + ":" + proxy.password;
    req += "Proxy-Authorization: Basic " + base64Encode(Bytes(cred.begin(), cred.end())) + "\r\n";
  }
  req += "\r\n";
  writeAll(s, req, deadline);
  // The reply has no body; read it byte by byte so nothing of the tunnel is consumed.
  std::string head;
  while (head.size() < 4 || head.compare(head.size() - 4, 4, "\r\n\r\n") != 0) {
    if (head.size() > 16 * 1024) throw NetError("proxy reply too long");
    uint8_t c;
    readExact(s, &c, 1, deadline);
    head += static_cast<char>(c);
  }
  const std::string statusLine = head.substr(0, head.find("\r\n"));
  const size_t sp = statusLine.find(' ');
  const int code = sp == std::string::npos ? 0 : std::atoi(statusLine.c_str() + sp + 1);
  if (code < 200 || code >= 300) throw NetError("proxy refused CONNECT " + target + ": " + statusLine);
}

void socks5Connect(Stream& s, const Url& proxy, const std::string& host, uint16_t port, bool remoteDns,
                   Deadline deadline) {
  const bool auth = !proxy.user.empty() || !proxy.password.empty();
  const std::vector<uint8_t> hello = auth ? std::vector<uint8_t>{5, 2, 0, 2} : std::vector<uint8_t>{5, 1, 0};
  writeAll(s, hello, deadline);
  uint8_t choice[2];
  readExact(s, choice, 2, deadline);
  if (choice[0] != 5) throw NetError("not a SOCKS5 proxy");
  if (choice[1] == 2) {  // RFC 1929 username/password
    if (proxy.user.size() > 255 || proxy.password.size() > 255) throw NetError("SOCKS5 credentials too long");
    std::vector<uint8_t> req{1, static_cast<uint8_t>(proxy.user.size())};
    req.insert(req.end(), proxy.user.begin(), proxy.user.end());
    req.push_back(static_cast<uint8_t>(proxy.password.size()));
    req.insert(req.end(), proxy.password.begin(), proxy.password.end());
    writeAll(s, req, deadline);
    uint8_t res[2];
    readExact(s, res, 2, deadline);
    if (res[1] != 0) throw NetError("SOCKS5 proxy rejected the credentials");
  } else if (choice[1] != 0) {
    throw NetError(auth ? "SOCKS5 proxy accepts none of our auth methods"
                        : "SOCKS5 proxy requires authentication");
  }

  std::vector<uint8_t> req{5, 1, 0};
  in_addr v4{};
  in6_addr v6{};
  if (inet_pton(AF_INET, host.c_str(), &v4) == 1) {
    req.push_back(1);
    req.insert(req.end(), reinterpret_cast<uint8_t*>(&v4), reinterpret_cast<uint8_t*>(&v4) + 4);
  } else if (inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
    req.push_back(4);
    req.insert(req.end(), reinterpret_cast<uint8_t*>(&v6), reinterpret_cast<uint8_t*>(&v6) + 16);
  } else if (remoteDns) {
    if (host.size() > 255) throw NetError("host name too long for SOCKS5");
    req.push_back(3);
    req.push_back(static_cast<uint8_t>(host.size()));
    req.insert(req.end(), host.begin(), host.end());
  } else {
    AddrInfo ai;
    resolve(host, port, AF_UNSPEC, ai);
    const addrinfo* pick = ai.list;  // IPv4 first: more proxies support it
    for (const addrinfo* a = ai.list; a; a = a->ai_next)
      if (a->ai_family == AF_INET) {
        pick = a;
        break;
      }
    if (pick->ai_family == AF_INET) {
      const auto* sa = reinterpret_cast<const sockaddr_in*>(pick->ai_addr);
      req.push_back(1);
      req.insert(req.end(), reinterpret_cast<const uint8_t*>(&sa->sin_addr),
                 reinterpret_cast<const uint8_t*>(&sa->sin_addr) + 4);
    } else {
      const auto* sa = reinterpret_cast<const sockaddr_in6*>(pick->ai_addr);
      req.push_back(4);
      req.insert(req.end(), reinterpret_cast<const uint8_t*>(&sa->sin6_addr),
                 reinterpret_cast<const uint8_t*>(&sa->sin6_addr) + 16);
    }
  }
  req.push_back(static_cast<uint8_t>(port >> 8));
  req.push_back(static_cast<uint8_t>(port & 0xff));
  writeAll(s, req, deadline);

  uint8_t res[4];
  readExact(s, res, 4, deadline);
  if (res[0] != 5) throw NetError("bad SOCKS5 reply");
  if (res[1] != 0) {
    static const char* kReasons[] = {"succeeded", "general failure", "not allowed by ruleset", "network unreachable",
                                     "host unreachable", "connection refused", "TTL expired",
                                     "command not supported", "address type not supported"};
    const std::string why = res[1] < 9 ? kReasons[res[1]] : "error " + std::to_string(res[1]);
    throw NetError("SOCKS5 proxy could not connect to " + authority(host, port) + ": " + why);
  }
  size_t skip = 0;  // bound address + port
  if (res[3] == 1) skip = 4 + 2;
  else if (res[3] == 4) skip = 16 + 2;
  else if (res[3] == 3) {
    uint8_t n;
    readExact(s, &n, 1, deadline);
    skip = n + 2u;
  } else {
    throw NetError("bad SOCKS5 reply address type");
  }
  std::vector<uint8_t> rest(skip);
  readExact(s, rest.data(), rest.size(), deadline);
}

void socks4Connect(Stream& s, const Url& proxy, const std::string& host, uint16_t port, bool socks4a,
                   Deadline deadline) {
  std::vector<uint8_t> req{4, 1, static_cast<uint8_t>(port >> 8), static_cast<uint8_t>(port & 0xff)};
  in_addr v4{};
  bool sendHost = false;
  if (inet_pton(AF_INET, host.c_str(), &v4) != 1) {
    if (socks4a) {
      sendHost = true;
      inet_pton(AF_INET, "0.0.0.1", &v4);  // 4a: "resolve the name below"
    } else {
      AddrInfo ai;
      resolve(host, port, AF_INET, ai);
      v4 = reinterpret_cast<const sockaddr_in*>(ai.list->ai_addr)->sin_addr;
    }
  }
  req.insert(req.end(), reinterpret_cast<uint8_t*>(&v4), reinterpret_cast<uint8_t*>(&v4) + 4);
  req.insert(req.end(), proxy.user.begin(), proxy.user.end());
  req.push_back(0);
  if (sendHost) {
    req.insert(req.end(), host.begin(), host.end());
    req.push_back(0);
  }
  writeAll(s, req, deadline);
  uint8_t res[8];
  readExact(s, res, 8, deadline);
  if (res[1] != 0x5a)
    throw NetError("SOCKS4 proxy could not connect to " + authority(host, port) + " (code " + std::to_string(res[1]) +
                   ")");
}

}  // namespace

std::unique_ptr<Stream> connect(const std::string& host, uint16_t port, bool tls, const ConnectOptions& opts,
                                Deadline deadline) {
  std::unique_ptr<Stream> s;
  if (opts.proxy.empty()) {
    s = tcpConnect(host, port, deadline);
  } else {
    const Url proxy = parseUrl(opts.proxy);
    static const char* kSchemes[] = {"http", "https", "socks", "socks5", "socks5h", "socks4", "socks4a"};
    if (std::find(std::begin(kSchemes), std::end(kSchemes), proxy.scheme) == std::end(kSchemes))
      throw NetError("unsupported proxy scheme: " + proxy.scheme);
    s = tcpConnect(proxy.host, proxy.port, deadline);
    if (proxy.scheme == "http") {
      httpConnect(*s, proxy, host, port, deadline);
    } else if (proxy.scheme == "https") {
      s = startTls(std::move(s), proxy.host, resolveTlsCaFile(opts.tlsCaFile), deadline);
      httpConnect(*s, proxy, host, port, deadline);
    } else if (proxy.scheme == "socks5" || proxy.scheme == "socks5h" || proxy.scheme == "socks") {
      socks5Connect(*s, proxy, host, port, proxy.scheme != "socks5", deadline);
    } else if (proxy.scheme == "socks4" || proxy.scheme == "socks4a") {
      socks4Connect(*s, proxy, host, port, proxy.scheme == "socks4a", deadline);
    } else {
      throw NetError("unsupported proxy scheme: " + proxy.scheme);
    }
  }
  if (tls) s = startTls(std::move(s), host, resolveTlsCaFile(opts.tlsCaFile), deadline);
  return s;
}

}  // namespace wa::net
