#include "net/net.h"

#include "net/sockets.h"

#include <algorithm>
#include <cctype>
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

}  // namespace

Result<Url> parseUrl(const std::string& url) {
  Url u;
  const size_t sep = url.find("://");
  if (sep == std::string::npos || sep == 0) return netError("invalid URL (no scheme): " + url, kNetBadInput);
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
    if (close == std::string::npos) return netError("invalid URL (IPv6 host): " + url, kNetBadInput);
    u.host = authority.substr(1, close - 1);
    if (close + 1 < authority.size()) {
      if (authority[close + 1] != ':') return netError("invalid URL (host): " + url, kNetBadInput);
      portStr = authority.substr(close + 2);
    }
  } else {
    const size_t colon = authority.rfind(':');
    u.host = authority.substr(0, colon);
    if (colon != std::string::npos) portStr = authority.substr(colon + 1);
  }
  if (u.host.empty()) return netError("invalid URL (no host): " + url, kNetBadInput);
  if (!portStr.empty()) {
    const auto port = parseUint(portStr);
    if (!std::all_of(portStr.begin(), portStr.end(),
                     [](char c) { return std::isdigit(static_cast<unsigned char>(c)); }) ||
        !port || *port > 65535 || *port == 0)
      return netError("invalid URL (port): " + url, kNetBadInput);
    u.port = static_cast<uint16_t>(*port);
  } else {
    u.port = defaultPort(u.scheme);
    if (!u.port) return netError("invalid URL (no port for scheme " + u.scheme + "): " + url, kNetBadInput);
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

Result<bool> waitFd(int fd, bool forWrite, Deadline deadline) {
  for (;;) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    if (left <= 0) return false;
    sock::PollFd p[2] = {{fd, forWrite ? sock::kWritable : sock::kReadable, 0}, {tCancelFd, sock::kReadable, 0}};
    const int rc = sock::poll(p, tCancelFd >= 0 ? 2 : 1, static_cast<int>(std::min<long long>(left, 1 << 30)));
    if (rc > 0) {
      if (tCancelFd >= 0 && p[1].revents) return netError("cancelled", kNetCancelled);
      return true;  // ready, or an error/hang-up the next call reports
    }
    if (rc < 0 && !sock::interrupted(sock::lastError()))
      return netError("poll failed: " + sock::errorText(sock::lastError()));
  }
}

Result<bool> waitIo(Stream& s, Io status, Deadline deadline) {
  if (status == Io::WantRead && s.hasPending()) return true;
  return waitFd(s.fd(), status == Io::WantWrite, deadline);
}

Result<size_t> readSome(Stream& s, std::span<uint8_t> buf, Deadline deadline) {
  for (;;) {
    WA_TRY(r, s.read(buf));
    if (r.status == Io::Ok) return r.n;
    if (r.status == Io::Eof) return size_t{0};
    WA_TRY(ready, waitIo(s, r.status, deadline));
    if (!ready) return netError("read timed out", kNetTimeout);
  }
}

Result<void> writeAll(Stream& s, std::span<const uint8_t> data, Deadline deadline) {
  size_t off = 0;
  while (off < data.size()) {
    WA_TRY(r, s.write(data.subspan(off)));
    if (r.status == Io::Ok) {
      off += r.n;
      continue;
    }
    if (r.status == Io::Eof) return netError("connection closed while writing", kNetClosed);
    WA_TRY(ready, waitIo(s, r.status, deadline));
    if (!ready) return netError("write timed out", kNetTimeout);
  }
  return {};
}

Result<std::string> resolveTlsCaFile(const std::string& configured) {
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
  return netError("no TLS CA bundle found: set Config::tlsCaFile to a PEM file or PEM text", kNetBadInput);
}

// ------------------------------------------------------------------- TCP

namespace {

class TcpStream final : public Stream {
 public:
  explicit TcpStream(int fd) : fd_(fd) {}
  ~TcpStream() override { sock::close(fd_); }
  TcpStream(const TcpStream&) = delete;
  TcpStream& operator=(const TcpStream&) = delete;

  Result<IoResult> read(std::span<uint8_t> buf) override {
    for (;;) {
      const long n = sock::recv(fd_, buf.data(), buf.size());
      if (n > 0) return IoResult{static_cast<size_t>(n), Io::Ok};
      if (n == 0) return IoResult{0, Io::Eof};
      const int err = sock::lastError();
      if (sock::interrupted(err)) continue;
      if (sock::wouldBlock(err)) return IoResult{0, Io::WantRead};
      return netError("recv failed: " + sock::errorText(err), kNetClosed);
    }
  }

  Result<IoResult> write(std::span<const uint8_t> data) override {
    for (;;) {
      const long n = sock::send(fd_, data.data(), data.size());
      if (n >= 0) return IoResult{static_cast<size_t>(n), Io::Ok};
      const int err = sock::lastError();
      if (sock::interrupted(err)) continue;
      if (sock::wouldBlock(err)) return IoResult{0, Io::WantWrite};
      return netError("send failed: " + sock::errorText(err), kNetClosed);
    }
  }

  int fd() const noexcept override { return fd_; }

 private:
  int fd_;
};

Result<std::unique_ptr<Stream>> tcpConnect(const std::string& host, uint16_t port, Deadline deadline) {
  std::string lastError = "no address";
  WA_TRY(addresses, sock::resolve(host, port, sock::Family::Any));
  for (const sock::Address& a : addresses) {
    const sock::Fd fd = sock::open(a.family);
    if (fd < 0) {
      lastError = sock::errorText(sock::lastError());
      continue;
    }
    int err = sock::connect(fd, a);
    if (sock::connectPending(err)) {
      auto ready = waitFd(fd, true, deadline);
      if (!ready || !*ready) {
        sock::close(fd);
        if (!ready) return std::unexpected(ready.error());
        return netError("connecting to " + host + ":" + std::to_string(port) + " timed out", kNetTimeout);
      }
      err = sock::socketError(fd);
    }
    if (err == 0) {
      sock::setNoDelay(fd);
      return std::unique_ptr<Stream>(std::make_unique<TcpStream>(fd));
    }
    lastError = sock::errorText(err);
    sock::close(fd);
  }
  return netError("cannot connect to " + host + ":" + std::to_string(port) + ": " + lastError);
}

// ---------------------------------------------------------------- proxies

Result<void> readExact(Stream& s, uint8_t* buf, size_t len, Deadline deadline) {
  size_t off = 0;
  while (off < len) {
    WA_TRY(n, readSome(s, {buf + off, len - off}, deadline));
    if (n == 0) return netError("proxy closed the connection", kNetClosed);
    off += n;
  }
  return {};
}

std::string authority(const std::string& host, uint16_t port) {
  return (host.find(':') != std::string::npos ? "[" + host + "]" : host) + ":" + std::to_string(port);
}

// HTTP CONNECT tunnel (what Node's https-proxy-agent does).
Result<void> httpConnect(Stream& s, const Url& proxy, const std::string& host, uint16_t port, Deadline deadline) {
  const std::string target = authority(host, port);
  std::string req = "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n";
  if (!proxy.user.empty() || !proxy.password.empty()) {
    const std::string cred = proxy.user + ":" + proxy.password;
    req += "Proxy-Authorization: Basic " + base64Encode(Bytes(cred.begin(), cred.end())) + "\r\n";
  }
  req += "\r\n";
  WA_TRY_VOID(writeAll(s, req, deadline));
  // The reply has no body; read it byte by byte so nothing of the tunnel is consumed.
  std::string head;
  while (head.size() < 4 || head.compare(head.size() - 4, 4, "\r\n\r\n") != 0) {
    if (head.size() > 16 * 1024) return netError("proxy reply too long");
    uint8_t c;
    WA_TRY_VOID(readExact(s, &c, 1, deadline));
    head += static_cast<char>(c);
  }
  const std::string statusLine = head.substr(0, head.find("\r\n"));
  const size_t sp = statusLine.find(' ');
  const int code = sp == std::string::npos ? 0 : std::atoi(statusLine.c_str() + sp + 1);
  if (code < 200 || code >= 300) return netError("proxy refused CONNECT " + target + ": " + statusLine);
  return {};
}

Result<void> socks5Connect(Stream& s, const Url& proxy, const std::string& host, uint16_t port, bool remoteDns,
                   Deadline deadline) {
  const bool auth = !proxy.user.empty() || !proxy.password.empty();
  const std::vector<uint8_t> hello = auth ? std::vector<uint8_t>{5, 2, 0, 2} : std::vector<uint8_t>{5, 1, 0};
  WA_TRY_VOID(writeAll(s, hello, deadline));
  uint8_t choice[2];
  WA_TRY_VOID(readExact(s, choice, 2, deadline));
  if (choice[0] != 5) return netError("not a SOCKS5 proxy");
  if (choice[1] == 2) {  // RFC 1929 username/password
    if (proxy.user.size() > 255 || proxy.password.size() > 255) return netError("SOCKS5 credentials too long", kNetBadInput);
    std::vector<uint8_t> req{1, static_cast<uint8_t>(proxy.user.size())};
    req.insert(req.end(), proxy.user.begin(), proxy.user.end());
    req.push_back(static_cast<uint8_t>(proxy.password.size()));
    req.insert(req.end(), proxy.password.begin(), proxy.password.end());
    WA_TRY_VOID(writeAll(s, req, deadline));
    uint8_t res[2];
    WA_TRY_VOID(readExact(s, res, 2, deadline));
    if (res[1] != 0) return netError("SOCKS5 proxy rejected the credentials");
  } else if (choice[1] != 0) {
    return netError(auth ? "SOCKS5 proxy accepts none of our auth methods" : "SOCKS5 proxy requires authentication");
  }

  std::vector<uint8_t> req{5, 1, 0};
  auto pushAddress = [&req](const sock::Address& a) {
    req.push_back(a.family == sock::Family::V4 ? 1 : 4);
    req.insert(req.end(), a.ip, a.ip + (a.family == sock::Family::V4 ? 4 : 16));
  };
  if (const auto ip = sock::parseIp(host)) {
    pushAddress(*ip);
  } else if (remoteDns) {
    if (host.size() > 255) return netError("host name too long for SOCKS5", kNetBadInput);
    req.push_back(3);
    req.push_back(static_cast<uint8_t>(host.size()));
    req.insert(req.end(), host.begin(), host.end());
  } else {
    WA_TRY(addrs, sock::resolve(host, port, sock::Family::Any));
    const auto v4 = std::find_if(addrs.begin(), addrs.end(),  // IPv4 first: more proxies support it
                                 [](const sock::Address& a) { return a.family == sock::Family::V4; });
    pushAddress(v4 != addrs.end() ? *v4 : addrs.front());
  }
  req.push_back(static_cast<uint8_t>(port >> 8));
  req.push_back(static_cast<uint8_t>(port & 0xff));
  WA_TRY_VOID(writeAll(s, req, deadline));

  uint8_t res[4];
  WA_TRY_VOID(readExact(s, res, 4, deadline));
  if (res[0] != 5) return netError("bad SOCKS5 reply");
  if (res[1] != 0) {
    static const char* kReasons[] = {"succeeded",           "general failure",       "not allowed by ruleset",
                                     "network unreachable", "host unreachable",      "connection refused",
                                     "TTL expired",         "command not supported", "address type not supported"};
    const std::string why = res[1] < 9 ? kReasons[res[1]] : "error " + std::to_string(res[1]);
    return netError("SOCKS5 proxy could not connect to " + authority(host, port) + ": " + why);
  }
  size_t skip = 0;  // bound address + port
  if (res[3] == 1) skip = 4 + 2;
  else if (res[3] == 4) skip = 16 + 2;
  else if (res[3] == 3) {
    uint8_t n;
    WA_TRY_VOID(readExact(s, &n, 1, deadline));
    skip = n + 2u;
  } else {
    return netError("bad SOCKS5 reply address type");
  }
  std::vector<uint8_t> rest(skip);
  return readExact(s, rest.data(), rest.size(), deadline);
}

Result<void> socks4Connect(Stream& s, const Url& proxy, const std::string& host, uint16_t port, bool socks4a,
                   Deadline deadline) {
  std::vector<uint8_t> req{4, 1, static_cast<uint8_t>(port >> 8), static_cast<uint8_t>(port & 0xff)};
  sock::Address v4{};
  bool sendHost = false;
  if (const auto ip = sock::parseIp(host); ip && ip->family == sock::Family::V4) {
    v4 = *ip;
  } else if (socks4a) {
    sendHost = true;
    v4.ip[3] = 1;  // 4a: 0.0.0.1, "resolve the name below"
  } else {
    WA_TRY(addrs, sock::resolve(host, port, sock::Family::V4));
    v4 = addrs.front();
  }
  req.insert(req.end(), v4.ip, v4.ip + 4);
  req.insert(req.end(), proxy.user.begin(), proxy.user.end());
  req.push_back(0);
  if (sendHost) {
    req.insert(req.end(), host.begin(), host.end());
    req.push_back(0);
  }
  WA_TRY_VOID(writeAll(s, req, deadline));
  uint8_t res[8];
  WA_TRY_VOID(readExact(s, res, 8, deadline));
  if (res[1] != 0x5a)
    return netError("SOCKS4 proxy could not connect to " + authority(host, port) + " (code " +
                    std::to_string(res[1]) + ")");
  return {};
}

}  // namespace

Result<std::unique_ptr<Stream>> connect(const std::string& host, uint16_t port, bool tls, const ConnectOptions& opts,
                                        Deadline deadline) {
  std::unique_ptr<Stream> s;
  if (opts.proxy.empty()) {
    WA_TRY(direct, tcpConnect(host, port, deadline));
    s = std::move(direct);
  } else {
    WA_TRY(proxy, parseUrl(opts.proxy));
    static const char* kSchemes[] = {"http", "https", "socks", "socks5", "socks5h", "socks4", "socks4a"};
    if (std::find(std::begin(kSchemes), std::end(kSchemes), proxy.scheme) == std::end(kSchemes))
      return netError("unsupported proxy scheme: " + proxy.scheme, kNetBadInput);
    WA_TRY(tunnel, tcpConnect(proxy.host, proxy.port, deadline));
    s = std::move(tunnel);
    if (proxy.scheme == "http") {
      WA_TRY_VOID(httpConnect(*s, proxy, host, port, deadline));
    } else if (proxy.scheme == "https") {
      WA_TRY(ca, resolveTlsCaFile(opts.tlsCaFile));
      WA_TRY(secured, startTls(std::move(s), proxy.host, ca, deadline));
      s = std::move(secured);
      WA_TRY_VOID(httpConnect(*s, proxy, host, port, deadline));
    } else if (proxy.scheme == "socks5" || proxy.scheme == "socks5h" || proxy.scheme == "socks") {
      WA_TRY_VOID(socks5Connect(*s, proxy, host, port, proxy.scheme != "socks5", deadline));
    } else {  // socks4, socks4a
      WA_TRY_VOID(socks4Connect(*s, proxy, host, port, proxy.scheme == "socks4a", deadline));
    }
  }
  if (tls) {
    WA_TRY(ca, resolveTlsCaFile(opts.tlsCaFile));
    WA_TRY(secured, startTls(std::move(s), host, ca, deadline));
    s = std::move(secured);
  }
  return s;
}

}  // namespace wa::net
