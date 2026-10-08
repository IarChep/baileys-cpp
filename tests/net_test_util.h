#pragma once
// Test servers for the networking code: a threaded TCP server, a TLS server
// wrapper (mbedTLS, blocking), and proxies (HTTP CONNECT over TCP or TLS,
// SOCKS4/4a, SOCKS5 with optional RFC 1929 auth).
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "common.h"
#include "crypto/cipher.h"
#include "socket_compat.h"
#include "test_certs.h"

namespace nettest {

// mbedTLS initializes PSA and its cipher-suite list lazily and without locks;
// do it before any server thread or client runs a handshake.
inline void warmUpMbedTls() {
  static std::once_flag once;
  std::call_once(once, [] {
    psa_crypto_init();
    mbedtls_ssl_list_ciphersuites();
  });
}

// A connection side: plain fd or server-side TLS on it. Blocking.
class Conn {
 public:
  explicit Conn(int fd) : fd_(fd) {}
  virtual ~Conn() = default;
  virtual long read(uint8_t* buf, size_t len) { return recvSome(fd_, buf, len); }  // <= 0: closed
  virtual bool writeAll(const uint8_t* buf, size_t len) {
    while (len) {
      const long n = sendSome(fd_, buf, len);
      if (n <= 0) return false;
      buf += n;
      len -= static_cast<size_t>(n);
    }
    return true;
  }
  bool writeAll(const std::string& s) { return writeAll(reinterpret_cast<const uint8_t*>(s.data()), s.size()); }
  virtual bool pending() const { return false; }
  int fd() const { return fd_; }
  // Reads until "\r\n\r\n" (byte by byte: nothing after it is consumed).
  std::string readHead() {
    std::string h;
    uint8_t c;
    while (h.size() < 4 || h.compare(h.size() - 4, 4, "\r\n\r\n") != 0) {
      if (read(&c, 1) <= 0) return {};
      h += static_cast<char>(c);
    }
    return h;
  }
  bool readExact(uint8_t* buf, size_t len) {
    while (len) {
      const long n = read(buf, len);
      if (n <= 0) return false;
      buf += n;
      len -= static_cast<size_t>(n);
    }
    return true;
  }

 protected:
  int fd_;
};

class TlsConn : public Conn {
 public:
  TlsConn(int fd, const char* certPem, const char* keyPem) : Conn(fd) {
    warmUpMbedTls();
    mbedtls_ssl_init(&ssl_);
    mbedtls_ssl_config_init(&conf_);
    mbedtls_x509_crt_init(&cert_);
    mbedtls_pk_init(&key_);
    mbedtls_x509_crt_parse(&cert_, reinterpret_cast<const unsigned char*>(certPem), std::strlen(certPem) + 1);
    mbedtls_pk_parse_key(&key_, reinterpret_cast<const unsigned char*>(keyPem), std::strlen(keyPem) + 1, nullptr, 0,
                         rng, nullptr);
    mbedtls_ssl_config_defaults(&conf_, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_rng(&conf_, rng, nullptr);
    mbedtls_ssl_conf_own_cert(&conf_, &cert_, &key_);
    mbedtls_ssl_setup(&ssl_, &conf_);
    mbedtls_ssl_set_bio(&ssl_, &fd_, send, recv, nullptr);
    int rc;
    while ((rc = mbedtls_ssl_handshake(&ssl_)) == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {}
    ok_ = rc == 0;
  }
  ~TlsConn() override {
    mbedtls_ssl_close_notify(&ssl_);
    mbedtls_ssl_free(&ssl_);
    mbedtls_ssl_config_free(&conf_);
    mbedtls_x509_crt_free(&cert_);
    mbedtls_pk_free(&key_);
  }
  bool ok() const { return ok_; }
  long read(uint8_t* buf, size_t len) override {
    for (;;) {
      const int rc = mbedtls_ssl_read(&ssl_, buf, len);
      if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
      return rc > 0 ? rc : 0;
    }
  }
  bool writeAll(const uint8_t* buf, size_t len) override {
    while (len) {
      const int rc = mbedtls_ssl_write(&ssl_, buf, len);
      if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
      if (rc <= 0) return false;
      buf += rc;
      len -= static_cast<size_t>(rc);
    }
    return true;
  }
  bool pending() const override { return mbedtls_ssl_get_bytes_avail(&ssl_) > 0; }

 private:
  static int rng(void*, unsigned char* out, size_t len) {
    const wa::Bytes b = wa::crypto::randomBytes(len);
    std::memcpy(out, b.data(), len);
    return 0;
  }
  static int send(void* ctx, const unsigned char* buf, size_t len) {
    const long n = sendSome(*static_cast<int*>(ctx), buf, len);
    return n < 0 ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : static_cast<int>(n);
  }
  static int recv(void* ctx, unsigned char* buf, size_t len) {
    const long n = recvSome(*static_cast<int*>(ctx), buf, len);
    return n < 0 ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : static_cast<int>(n);
  }
  mbedtls_ssl_context ssl_;
  mbedtls_ssl_config conf_;
  mbedtls_x509_crt cert_;
  mbedtls_pk_context key_;
  bool ok_ = false;
};

// Accepts on 127.0.0.1:<ephemeral>, one thread per connection.
class TcpServer {
 public:
  explicit TcpServer(std::function<void(int fd)> handler) : handler_(std::move(handler)) {
    warmUpMbedTls();
    wa::net::sock::startup();
    listen_ = static_cast<int>(::socket(AF_INET, SOCK_STREAM, 0));
    const int one = 1;
    ::setsockopt(listen_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof one);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::bind(listen_, reinterpret_cast<sockaddr*>(&a), sizeof a);
    ::listen(listen_, 64);
    socklen_t len = sizeof a;
    ::getsockname(listen_, reinterpret_cast<sockaddr*>(&a), &len);
    port_ = ntohs(a.sin_port);
    acceptor_ = std::thread([this] { acceptLoop(); });
  }
  ~TcpServer() {
    stop_ = true;
    stopListening(listen_);
    acceptor_.join();
    {
      std::lock_guard<std::mutex> lk(m_);
      for (int fd : fds_) ::shutdown(fd, SHUT_RDWR);
    }
    for (auto& t : threads_) t.join();
    for (int fd : fds_) closeSock(fd);
    closeSock(listen_);
  }
  uint16_t port() const { return port_; }
  int connections() const { return connections_; }

 private:
  void acceptLoop() {
    while (!stop_) {
      const int fd = static_cast<int>(::accept(listen_, nullptr, nullptr));
      if (fd < 0) {
        if (stop_) return;
        continue;
      }
      ++connections_;
      std::lock_guard<std::mutex> lk(m_);
      fds_.push_back(fd);
      threads_.emplace_back([this, fd] {
        handler_(fd);
        ::shutdown(fd, SHUT_RDWR);
      });
    }
  }
  std::function<void(int)> handler_;
  int listen_ = -1;
  uint16_t port_ = 0;
  std::atomic<bool> stop_{false};
  std::atomic<int> connections_{0};
  std::mutex m_;
  std::vector<int> fds_;  // shut down to unblock handlers, closed after them
  std::vector<std::thread> threads_;
  std::thread acceptor_;
};

inline int dial(const std::string& host, uint16_t port) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  wa::net::sock::startup();
  if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) return -1;
  int fd = -1;
  for (addrinfo* a = res; a; a = a->ai_next) {
    fd = static_cast<int>(::socket(a->ai_family, a->ai_socktype, a->ai_protocol));
    if (fd >= 0 && ::connect(fd, a->ai_addr, static_cast<int>(a->ai_addrlen)) == 0) break;
    if (fd >= 0) closeSock(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  return fd;
}

// Copies bytes both ways until either side closes.
inline void pipeBoth(Conn& a, Conn& b) {
  uint8_t buf[16 * 1024];
  for (;;) {
    PollFd p[2] = {pollIn(a.fd()), pollIn(b.fd())};
    if (!a.pending() && !b.pending() && pollSocks(p, 2, -1) <= 0) return;
    for (int i = 0; i < 2; ++i) {
      Conn& from = i == 0 ? a : b;
      Conn& to = i == 0 ? b : a;
      if (!(p[i].revents & (POLLIN | POLLHUP | POLLERR)) && !from.pending()) continue;
      do {
        const long n = from.read(buf, sizeof buf);
        if (n <= 0 || !to.writeAll(buf, static_cast<size_t>(n))) return;
      } while (from.pending());
      p[i].revents = 0;
    }
  }
}

class Proxy {
 public:
  enum class Kind { HttpConnect, HttpsConnect, Socks4, Socks5 };

  explicit Proxy(Kind kind, std::string user = "", std::string pass = "")
      : kind_(kind), user_(std::move(user)), pass_(std::move(pass)), server_([this](int fd) { handle(fd); }) {}

  // For Config::agent / fetchAgent. socks4 URLs say socks4a so names go to the proxy.
  std::string url(const std::string& userInfo = "") const {
    static const char* kSchemes[] = {"http", "https", "socks4a", "socks5h"};
    std::string ui = userInfo;
    if (ui.empty() && !user_.empty()) ui = user_ + (kind_ == Kind::Socks4 ? "" : ":" + pass_);
    return std::string(kSchemes[static_cast<int>(kind_)]) + "://" + (ui.empty() ? "" : ui + "@") +
           "localhost:" + std::to_string(server_.port());
  }
  int connections() const { return server_.connections(); }
  std::vector<std::string> targets() {
    std::lock_guard<std::mutex> lk(m_);
    return targets_;
  }

 private:
  void handle(int fd) {
    std::unique_ptr<Conn> c;
    if (kind_ == Kind::HttpsConnect) {
      auto t = std::make_unique<TlsConn>(fd, testcerts::kLocalhostCert, testcerts::kLocalhostKey);
      if (!t->ok()) return;
      c = std::move(t);
    } else {
      c = std::make_unique<Conn>(fd);
    }
    std::string host;
    uint16_t port = 0;
    if (kind_ == Kind::HttpConnect || kind_ == Kind::HttpsConnect) {
      if (!httpConnect(*c, host, port)) return;
    } else if (kind_ == Kind::Socks5) {
      if (!socks5(*c, host, port)) return;
    } else if (!socks4(*c, host, port)) {
      return;
    }
    {
      std::lock_guard<std::mutex> lk(m_);
      targets_.push_back(host + ":" + std::to_string(port));
    }
    const int up = dial(host, port);
    if (up < 0) return;
    Conn upstream(up);
    reply(*c, true);
    pipeBoth(*c, upstream);
    closeSock(up);
  }

  void reply(Conn& c, bool ok) {
    if (kind_ == Kind::HttpConnect || kind_ == Kind::HttpsConnect)
      c.writeAll(ok ? "HTTP/1.1 200 Connection established\r\n\r\n" : "HTTP/1.1 502 Bad Gateway\r\n\r\n");
    else if (kind_ == Kind::Socks5)
      c.writeAll(std::string(ok ? "\x05\x00\x00\x01" : "\x05\x05\x00\x01", 4) + std::string(6, '\0'));
    else c.writeAll(std::string("\x00", 1) + (ok ? "\x5a" : "\x5b") + std::string(6, '\0'));
  }

  bool httpConnect(Conn& c, std::string& host, uint16_t& port) {
    const std::string head = c.readHead();
    if (head.rfind("CONNECT ", 0) != 0) return false;
    const std::string target = head.substr(8, head.find(' ', 8) - 8);
    const size_t colon = target.rfind(':');
    host = target.substr(0, colon);
    if (!host.empty() && host[0] == '[') host = host.substr(1, host.size() - 2);
    port = static_cast<uint16_t>(std::stoi(target.substr(colon + 1)));
    if (!user_.empty()) {
      const std::string cred = user_ + ":" + pass_;
      const std::string expected =
          "Proxy-Authorization: Basic " + wa::base64Encode(wa::Bytes(cred.begin(), cred.end())) + "\r\n";
      if (head.find(expected) == std::string::npos) {
        c.writeAll("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n");
        return false;
      }
    }
    return true;
  }

  bool socks5(Conn& c, std::string& host, uint16_t& port) {
    uint8_t h[2];
    if (!c.readExact(h, 2) || h[0] != 5) return false;
    std::vector<uint8_t> methods(h[1]);
    if (!c.readExact(methods.data(), methods.size())) return false;
    const uint8_t want = user_.empty() ? 0 : 2;
    if (std::find(methods.begin(), methods.end(), want) == methods.end()) {
      c.writeAll(std::string("\x05\xff", 2));
      return false;
    }
    c.writeAll(std::string("\x05", 1) + static_cast<char>(want));
    if (want == 2) {
      uint8_t v, n;
      if (!c.readExact(&v, 1) || !c.readExact(&n, 1)) return false;
      std::string u(n, '\0');
      c.readExact(reinterpret_cast<uint8_t*>(u.data()), n);
      c.readExact(&n, 1);
      std::string p(n, '\0');
      c.readExact(reinterpret_cast<uint8_t*>(p.data()), n);
      const bool ok = u == user_ && p == pass_;
      c.writeAll(std::string("\x01", 1) + (ok ? '\0' : '\x01'));
      if (!ok) return false;
    }
    uint8_t req[4];
    if (!c.readExact(req, 4) || req[1] != 1) return false;
    if (req[3] == 1) {
      uint8_t a[4];
      c.readExact(a, 4);
      char s[INET_ADDRSTRLEN];
      inet_ntop(AF_INET, a, s, sizeof s);
      host = s;
    } else if (req[3] == 4) {
      uint8_t a[16];
      c.readExact(a, 16);
      char s[INET6_ADDRSTRLEN];
      inet_ntop(AF_INET6, a, s, sizeof s);
      host = s;
    } else {
      uint8_t n;
      c.readExact(&n, 1);
      host.assign(n, '\0');
      c.readExact(reinterpret_cast<uint8_t*>(host.data()), n);
    }
    uint8_t p[2];
    c.readExact(p, 2);
    port = static_cast<uint16_t>((p[0] << 8) | p[1]);
    return true;
  }

  bool socks4(Conn& c, std::string& host, uint16_t& port) {
    uint8_t h[8];
    if (!c.readExact(h, 8) || h[0] != 4 || h[1] != 1) return false;
    port = static_cast<uint16_t>((h[2] << 8) | h[3]);
    auto readZ = [&] {
      std::string s;
      uint8_t ch;
      while (c.readExact(&ch, 1) && ch) s += static_cast<char>(ch);
      return s;
    };
    const std::string userId = readZ();
    if (!user_.empty() && userId != user_) {
      reply(c, false);
      return false;
    }
    if (h[4] == 0 && h[5] == 0 && h[6] == 0 && h[7] != 0) {
      host = readZ();  // 4a
    } else {
      char s[INET_ADDRSTRLEN];
      inet_ntop(AF_INET, h + 4, s, sizeof s);
      host = s;
    }
    return true;
  }

  Kind kind_;
  std::string user_, pass_;
  std::mutex m_;
  std::vector<std::string> targets_;
  TcpServer server_;  // last: its threads use the members above
};

}  // namespace nettest
