// Networking: URL parsing, the HTTP client, the WebSocket client, TLS
// verification and every proxy kind, against local servers (IXWebSocket's
// WebSocket server as an independent implementation, plus hand-written
// HTTP servers and proxies in net_test_util.h).
#include <gtest/gtest.h>
#include <ixwebsocket/IXWebSocketServer.h>
#include <zlib.h>

#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>

#include "net/net.h"
#include "net_test_util.h"
#include "socket/ws_client.h"
#include "utils/http.h"

using namespace wa;
using nettest::Conn;
using nettest::Proxy;
using nettest::TcpServer;

namespace {

// ------------------------------------------------------------ HTTP server

std::string gzip(const std::string& data) {
  z_stream z{};
  deflateInit2(&z, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY);
  std::string out(deflateBound(&z, data.size()) + 32, '\0');
  z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(data.data()));
  z.avail_in = static_cast<uInt>(data.size());
  z.next_out = reinterpret_cast<Bytef*>(out.data());
  z.avail_out = static_cast<uInt>(out.size());
  deflate(&z, Z_FINISH);
  out.resize(z.total_out);
  deflateEnd(&z);
  return out;
}

std::string bigBody() {
  std::string s(2 * 1024 * 1024 + 123, '\0');
  for (size_t i = 0; i < s.size(); ++i) s[i] = static_cast<char>(i * 7 + (i >> 11));
  return s;
}

// Routes by path. Records the last request head.
struct HttpApp {
  std::mutex m;
  std::string lastHead;
  std::string lastBody;

  void serve(Conn& c) {
    const std::string head = c.readHead();
    if (head.empty()) return;
    std::string body;
    if (const size_t cl = head.find("Content-Length: "); cl != std::string::npos) {
      body.resize(std::stoul(head.substr(cl + 16)));
      c.readExact(reinterpret_cast<uint8_t*>(body.data()), body.size());
    }
    {
      std::lock_guard<std::mutex> lk(m);
      lastHead = head;
      lastBody = body;
    }
    const std::string method = head.substr(0, head.find(' '));
    const size_t p0 = head.find(' ') + 1;
    const std::string path = head.substr(p0, head.find(' ', p0) - p0);
    auto respond = [&](const std::string& status, const std::string& extra, const std::string& b) {
      c.writeAll("HTTP/1.1 " + status + "\r\nContent-Length: " + std::to_string(b.size()) + "\r\n" + extra +
                 "\r\n" + b);
    };
    if (path == "/length") {
      respond("200 OK", "X-Test: yes\r\n", "hello length");
    } else if (path == "/chunked") {
      c.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n1\r\n \r\n5\r\nchunk\r\n0\r\n"
                 "X-Trailer: t\r\n\r\n");
    } else if (path == "/eof") {
      c.writeAll("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil the end");
    } else if (path == "/gzip") {
      respond("200 OK", "Content-Encoding: gzip\r\n", gzip(std::string(10000, 'z') + "tail"));
    } else if (path == "/redirect") {
      respond("302 Found", "Location: length\r\n", "");  // relative
    } else if (path == "/see-other") {
      respond("303 See Other", "Location: /echo\r\n", "");
    } else if (path == "/loop") {
      respond("302 Found", "Location: /loop\r\n", "");
    } else if (path == "/echo") {
      respond("200 OK", "", method + ":" + body);
    } else if (path == "/big") {
      respond("200 OK", "", bigBody());
    } else if (path == "/interim") {
      c.writeAll("HTTP/1.1 100 Continue\r\n\r\n");
      respond("200 OK", "", "after 100");
    } else if (path == "/silent") {
      uint8_t b;
      c.read(&b, 1);  // never answers
    } else {
      respond("404 Not Found", "", "nope");
    }
  }
};

struct HttpServer {
  explicit HttpServer(bool tls = false, bool otherCert = false)
      : server([this, tls, otherCert](int fd) {
          if (tls) {
            nettest::TlsConn c(fd, otherCert ? testcerts::kOtherCert : testcerts::kLocalhostCert,
                               otherCert ? testcerts::kOtherKey : testcerts::kLocalhostKey);
            if (c.ok()) app.serve(c);
          } else {
            Conn c(fd);
            app.serve(c);
          }
        }),
        scheme(tls ? "https" : "http") {}
  std::string url(const std::string& path, const std::string& host = "localhost") const {
    return scheme + "://" + host + ":" + std::to_string(server.port()) + path;
  }
  HttpApp app;
  TcpServer server;
  std::string scheme;
};

// ------------------------------------------------------- WebSocket server

std::filesystem::path writeTemp(const std::string& name, const char* content) {
  auto p = std::filesystem::temp_directory_path() / name;
  std::ofstream(p) << content;
  return p;
}

int freePort() {
  TcpServer probe([](int) {});
  return probe.port();
}

// IXWebSocket server: echoes messages; "close" makes it close with 4000/"bye".
// wss: a test TLS terminator in front of it (IXWebSocket's own TLS server
// leaks its key on every connection).
struct WsEcho {
  explicit WsEcho(bool tls = false) : port(freePort()), server(port, "127.0.0.1") {
    server.setOnClientMessageCallback(
        [this](std::shared_ptr<ix::ConnectionState>, ix::WebSocket& ws, const ix::WebSocketMessagePtr& msg) {
          if (msg->type == ix::WebSocketMessageType::Open) {
            std::lock_guard<std::mutex> lk(m);
            headers.clear();
            for (const auto& [k, v] : msg->openInfo.headers) headers[k] = v;
            uri = msg->openInfo.uri;
          } else if (msg->type == ix::WebSocketMessageType::Message) {
            if (msg->str == "close") ws.close(4000, "bye");
            else ws.sendBinary(msg->str);
          }
        });
    if (!server.listen().first) throw std::runtime_error("listen failed");
    server.start();
    if (tls) {
      terminator = std::make_unique<TcpServer>([this](int fd) {
        nettest::TlsConn c(fd, testcerts::kLocalhostCert, testcerts::kLocalhostKey);
        if (!c.ok()) return;
        const int up = nettest::dial("127.0.0.1", static_cast<uint16_t>(port));
        if (up < 0) return;
        Conn upstream(up);
        nettest::pipeBoth(c, upstream);
        ::close(up);
      });
    }
  }
  ~WsEcho() {
    terminator.reset();
    server.stop();
  }
  std::string url(const std::string& host = "localhost") const {
    return (terminator ? "wss://" : "ws://") + host + ":" + std::to_string(terminator ? terminator->port() : port) +
           "/ws/chat?x=1";
  }
  int port;
  ix::WebSocketServer server;
  std::unique_ptr<TcpServer> terminator;
  std::mutex m;
  std::map<std::string, std::string> headers;
  std::string uri;
};

// Collects a WsClient's callbacks.
struct WsProbe {
  std::mutex m;
  std::condition_variable cv;
  bool opened = false, closed = false;
  std::vector<Bytes> messages;
  uint16_t code = 0;
  std::string reason;

  void attach(socket::WsClient& ws) {
    ws.onOpen = [this] {
      std::lock_guard<std::mutex> lk(m);
      opened = true;
      cv.notify_all();
    };
    ws.onBytes = [this](Bytes b) {
      std::lock_guard<std::mutex> lk(m);
      messages.push_back(std::move(b));
      cv.notify_all();
    };
    ws.onClose = [this](uint16_t c, std::string r) {
      std::lock_guard<std::mutex> lk(m);
      EXPECT_FALSE(closed) << "onClose fired twice";
      closed = true;
      code = c;
      reason = std::move(r);
      cv.notify_all();
    };
  }
  template <class P>
  bool waitFor(P pred, int ms = 10000) {
    std::unique_lock<std::mutex> lk(m);
    return cv.wait_for(lk, std::chrono::milliseconds(ms), pred);
  }
};

Bytes pattern(size_t n) {
  Bytes b(n);
  for (size_t i = 0; i < n; ++i) b[i] = static_cast<uint8_t>(i * 31 + (i >> 8));
  return b;
}

// Opens, echoes a small and a 200 KB message (64-bit length), closes.
void roundTrip(const std::string& url, const socket::WsOptions& opts) {
  socket::WsClient ws(url, opts);
  WsProbe probe;
  probe.attach(ws);
  ws.connect();
  ASSERT_TRUE(probe.waitFor([&] { return probe.opened || probe.closed; }));
  ASSERT_TRUE(probe.opened) << "closed: " << probe.code << " " << probe.reason;
  EXPECT_TRUE(ws.isOpen());
  const Bytes small{1, 2, 3}, mid = pattern(300), big = pattern(200 * 1024);
  ws.send(small);
  ws.send(mid);
  ws.send(big);
  ASSERT_TRUE(probe.waitFor([&] { return probe.messages.size() == 3; }));
  EXPECT_EQ(probe.messages[0], small);
  EXPECT_EQ(probe.messages[1], mid);
  EXPECT_EQ(probe.messages[2], big);
  ws.close();
  EXPECT_TRUE(probe.closed);
  EXPECT_EQ(probe.code, 1000);
  EXPECT_FALSE(ws.isOpen());
}

utils::HttpResult get(const std::string& url, utils::HttpOptions o = {}) {
  if (o.tlsCaFile.empty()) o.tlsCaFile = testcerts::kLocalhostCert;
  o.timeoutSecs = o.timeoutSecs == 60 ? 10 : o.timeoutSecs;
  return utils::httpRequest("GET", url, "", o);
}

}  // namespace

// ================================================================= URLs

TEST(Net, ParsesUrls) {
  net::Url u = net::parseUrl("wss://web.whatsapp.com/ws/chat?ED=x#frag");
  EXPECT_EQ(u.scheme, "wss");
  EXPECT_EQ(u.host, "web.whatsapp.com");
  EXPECT_EQ(u.port, 443);
  EXPECT_EQ(u.target, "/ws/chat?ED=x");
  EXPECT_EQ(net::hostHeader(u), "web.whatsapp.com");

  u = net::parseUrl("SOCKS5H://us%40er:p%3Ass@[::1]:1081");
  EXPECT_EQ(u.scheme, "socks5h");
  EXPECT_EQ(u.host, "::1");
  EXPECT_EQ(u.port, 1081);
  EXPECT_EQ(u.user, "us@er");
  EXPECT_EQ(u.password, "p:ss");
  EXPECT_EQ(u.target, "/");
  EXPECT_EQ(net::hostHeader(u), "[::1]:1081");

  u = net::parseUrl("http://h:8080?q=1");
  EXPECT_EQ(u.port, 8080);
  EXPECT_EQ(u.target, "/?q=1");
  EXPECT_EQ(net::hostHeader(u), "h:8080");
  EXPECT_EQ(net::parseUrl("socks4://proxy").port, 1080);

  EXPECT_THROW(net::parseUrl("no-scheme"), net::NetError);
  EXPECT_THROW(net::parseUrl("http://:80/"), net::NetError);
  EXPECT_THROW(net::parseUrl("http://h:99999/"), net::NetError);
  EXPECT_THROW(net::parseUrl("ftp://h/"), net::NetError);  // no default port
}

// ================================================================= HTTP

TEST(Net, HttpBodiesRedirectsAndCompression) {
  HttpServer s;
  auto r = get(s.url("/length"));
  EXPECT_EQ(r.status, 200) << r.error;
  EXPECT_EQ(r.body, "hello length");
  EXPECT_EQ(r.headers["X-Test"], "yes");
  {
    std::lock_guard<std::mutex> lk(s.app.m);
    EXPECT_NE(s.app.lastHead.find("Host: localhost:" + std::to_string(s.server.port()) + "\r\n"), std::string::npos);
    EXPECT_NE(s.app.lastHead.find("Connection: close\r\n"), std::string::npos);
  }
  EXPECT_EQ(get(s.url("/chunked")).body, "hello chunk");
  EXPECT_EQ(get(s.url("/eof")).body, "until the end");
  EXPECT_EQ(get(s.url("/interim")).body, "after 100");

  utils::HttpOptions gz;
  gz.decompress = true;
  r = get(s.url("/gzip"), gz);
  EXPECT_EQ(r.body, std::string(10000, 'z') + "tail");
  {
    std::lock_guard<std::mutex> lk(s.app.m);
    EXPECT_NE(s.app.lastHead.find("Accept-Encoding: gzip, deflate"), std::string::npos);
  }
  EXPECT_NE(get(s.url("/gzip")).body, std::string(10000, 'z') + "tail");  // not asked: left compressed

  r = get(s.url("/redirect"));
  EXPECT_EQ(r.status, 200);
  EXPECT_EQ(r.body, "hello length");
  utils::HttpOptions noFollow;
  noFollow.followRedirects = false;
  r = get(s.url("/redirect"), noFollow);
  EXPECT_EQ(r.status, 302);
  EXPECT_EQ(r.headers["Location"], "length");
  r = get(s.url("/loop"));
  EXPECT_EQ(r.status, 0);
  EXPECT_NE(r.error.find("too many redirects"), std::string::npos);

  utils::HttpOptions post;
  post.headers["Content-Type"] = "text/plain";
  post.headers["X-Custom"] = "1";
  r = utils::httpRequest("POST", s.url("/echo"), "payload", post);
  EXPECT_EQ(r.body, "POST:payload");
  {
    std::lock_guard<std::mutex> lk(s.app.m);
    EXPECT_NE(s.app.lastHead.find("Content-Type: text/plain\r\n"), std::string::npos);
    EXPECT_NE(s.app.lastHead.find("X-Custom: 1\r\n"), std::string::npos);
    EXPECT_NE(s.app.lastHead.find("Content-Length: 7\r\n"), std::string::npos);
  }
  r = utils::httpRequest("POST", s.url("/see-other"), "payload", post);  // 303: GET without the body
  EXPECT_EQ(r.body, "GET:");
  r = get(s.url("/missing"));
  EXPECT_EQ(r.status, 404);
  EXPECT_EQ(r.body, "nope");
}

TEST(Net, HttpStreamsLargeBodiesAndReportsErrors) {
  HttpServer s;
  std::string streamed;
  size_t calls = 0;
  const auto r = utils::httpRequest("GET", s.url("/big"), "", {}, [&](const std::string& chunk) {
    streamed += chunk;
    ++calls;
  });
  EXPECT_EQ(r.status, 200) << r.error;
  EXPECT_TRUE(r.body.empty());
  EXPECT_EQ(streamed, bigBody());
  EXPECT_GT(calls, 10u);

  // error statuses are not streamed
  streamed.clear();
  const auto nf = utils::httpRequest("GET", s.url("/missing"), "", {}, [&](const std::string& c) { streamed += c; });
  EXPECT_EQ(nf.status, 404);
  EXPECT_EQ(nf.body, "nope");
  EXPECT_TRUE(streamed.empty());

  utils::HttpOptions quick;
  quick.timeoutSecs = 1;
  const auto t0 = std::chrono::steady_clock::now();
  const auto timeout = get(s.url("/silent"), quick);
  EXPECT_EQ(timeout.status, 0);
  EXPECT_NE(timeout.error.find("timed out"), std::string::npos) << timeout.error;
  EXPECT_LT(std::chrono::steady_clock::now() - t0, std::chrono::seconds(5));

  int closedPort;
  {
    TcpServer gone([](int) {});
    closedPort = gone.port();
  }
  const auto refused = get("http://127.0.0.1:" + std::to_string(closedPort) + "/");
  EXPECT_EQ(refused.status, 0);
  EXPECT_NE(refused.error.find("cannot connect"), std::string::npos) << refused.error;
  EXPECT_NE(get("gopher://x:70/").error.find("unsupported"), std::string::npos);
}

// ================================================================== TLS

TEST(Net, TlsVerifiesCertificatesAndNames) {
  HttpServer s(/*tls=*/true);
  auto r = get(s.url("/length"));  // CA = the server's self-signed cert
  EXPECT_EQ(r.status, 200) << r.error;
  EXPECT_EQ(r.body, "hello length");

  utils::HttpOptions wrongCa;
  wrongCa.tlsCaFile = testcerts::kOtherCert;
  r = get(s.url("/length"), wrongCa);
  EXPECT_EQ(r.status, 0);
  EXPECT_NE(r.error.find("TLS handshake with localhost failed"), std::string::npos) << r.error;

  utils::HttpOptions none;
  none.tlsCaFile = "NONE";
  EXPECT_EQ(get(s.url("/length"), none).status, 200);

  // a CA file on disk works like PEM text
  utils::HttpOptions file;
  file.tlsCaFile = writeTemp("baileys-test-ca.pem", testcerts::kLocalhostCert).string();
  EXPECT_EQ(get(s.url("/length"), file).status, 200);

  // right CA, wrong name: the server presents CN=other for "localhost"
  HttpServer other(/*tls=*/true, /*otherCert=*/true);
  utils::HttpOptions otherCa;
  otherCa.tlsCaFile = testcerts::kOtherCert;
  r = get(other.url("/length"), otherCa);
  EXPECT_EQ(r.status, 0);
  EXPECT_NE(r.error.find("CN"), std::string::npos) << r.error;  // "The certificate Common Name (CN) does not match"

  utils::HttpOptions missing;
  missing.tlsCaFile = "/nonexistent/ca.pem";
  EXPECT_NE(get(s.url("/length"), missing).error.find("cannot load TLS CA bundle"), std::string::npos);
}

// =============================================================== proxies

TEST(Net, HttpThroughEveryProxyKind) {
  HttpServer plain;
  HttpServer secure(/*tls=*/true);
  for (auto kind : {Proxy::Kind::HttpConnect, Proxy::Kind::HttpsConnect, Proxy::Kind::Socks4, Proxy::Kind::Socks5}) {
    for (bool auth : {false, true}) {
      Proxy proxy(kind, auth ? "user" : "", auth ? "s3cret" : "");
      SCOPED_TRACE(proxy.url());
      utils::HttpOptions o;
      o.proxy = proxy.url();
      o.tlsCaFile = testcerts::kLocalhostCert;  // for https targets and the https proxy
      auto r = get(plain.url("/length"), o);
      EXPECT_EQ(r.status, 200) << r.error;
      EXPECT_EQ(r.body, "hello length");
      r = get(secure.url("/chunked"), o);  // TLS inside the tunnel (TLS in TLS for https proxies)
      EXPECT_EQ(r.status, 200) << r.error;
      EXPECT_EQ(r.body, "hello chunk");
      EXPECT_EQ(proxy.connections(), 2);
      const auto targets = proxy.targets();
      ASSERT_EQ(targets.size(), 2u);
      EXPECT_EQ(targets[0], "localhost:" + std::to_string(plain.server.port()));  // names resolved by the proxy
    }
  }
}

TEST(Net, ProxyFailuresAreReported) {
  HttpServer s;
  Proxy httpAuth(Proxy::Kind::HttpConnect, "user", "pw");
  utils::HttpOptions o;
  o.proxy = httpAuth.url("user:wrong");
  auto r = get(s.url("/length"), o);
  EXPECT_EQ(r.status, 0);
  EXPECT_NE(r.error.find("407"), std::string::npos) << r.error;

  Proxy socksAuth(Proxy::Kind::Socks5, "user", "pw");
  o.proxy = socksAuth.url("user:wrong");
  EXPECT_NE(get(s.url("/length"), o).error.find("rejected the credentials"), std::string::npos);
  o.proxy = "socks5://localhost:" + socksAuth.url().substr(socksAuth.url().rfind(':') + 1);
  EXPECT_NE(get(s.url("/length"), o).error.find("requires authentication"), std::string::npos);

  // SOCKS5 without h: the client resolves the name and sends an address
  Proxy socks(Proxy::Kind::Socks5);
  o.proxy = "socks5://localhost:" + socks.url().substr(socks.url().rfind(':') + 1);
  EXPECT_EQ(get(s.url("/length"), o).status, 200);
  const auto targets = socks.targets();
  ASSERT_EQ(targets.size(), 1u);
  EXPECT_EQ(targets[0], "127.0.0.1:" + std::to_string(s.server.port()));  // IPv4 preferred

  o.proxy = "ftp://localhost:1";
  EXPECT_NE(get(s.url("/length"), o).error.find("unsupported proxy scheme"), std::string::npos);
}

// ============================================================ WebSocket

TEST(Net, WebSocketEchoPlainAndTls) {
  WsEcho plain;
  socket::WsOptions o;
  o.origin = "https://web.whatsapp.com";
  o.headers["X-Extra"] = "42";
  roundTrip(plain.url(), o);
  {
    std::lock_guard<std::mutex> lk(plain.m);
    EXPECT_EQ(plain.headers["Origin"], "https://web.whatsapp.com");
    EXPECT_EQ(plain.headers["X-Extra"], "42");
    EXPECT_EQ(plain.uri, "/ws/chat?x=1");
  }
  WsEcho secure(/*tls=*/true);
  socket::WsOptions t;
  t.tlsCaFile = testcerts::kLocalhostCert;
  roundTrip(secure.url(), t);

  // wrong trust anchor: never opens, one onClose with the reason (against a
  // test TLS server: IXWebSocket's leaks on failed handshakes)
  TcpServer tlsServer([](int fd) { nettest::TlsConn c(fd, testcerts::kLocalhostCert, testcerts::kLocalhostKey); });
  socket::WsOptions bad;
  bad.tlsCaFile = testcerts::kOtherCert;
  socket::WsClient ws("wss://localhost:" + std::to_string(tlsServer.port()) + "/", bad);
  WsProbe probe;
  probe.attach(ws);
  ws.connect();
  ASSERT_TRUE(probe.waitFor([&] { return probe.closed; }));
  EXPECT_FALSE(probe.opened);
  EXPECT_EQ(probe.code, 1006);
  EXPECT_NE(probe.reason.find("TLS handshake"), std::string::npos) << probe.reason;
}

TEST(Net, WebSocketThroughProxies) {
  WsEcho plain;
  WsEcho secure(/*tls=*/true);
  for (auto kind : {Proxy::Kind::HttpConnect, Proxy::Kind::HttpsConnect, Proxy::Kind::Socks4, Proxy::Kind::Socks5}) {
    Proxy proxy(kind, "u", "p");
    SCOPED_TRACE(proxy.url());
    socket::WsOptions o;
    o.proxy = proxy.url();
    o.tlsCaFile = testcerts::kLocalhostCert;
    roundTrip(plain.url(), o);
    roundTrip(secure.url(), o);
    EXPECT_EQ(proxy.connections(), 2);
  }
}

TEST(Net, WebSocketCloseCodesAndCancellation) {
  WsEcho server;
  {  // the server closes: its code and reason reach onClose
    socket::WsClient ws(server.url());
    WsProbe probe;
    probe.attach(ws);
    ws.connect();
    ASSERT_TRUE(probe.waitFor([&] { return probe.opened; }));
    ws.send(Bytes{'c', 'l', 'o', 's', 'e'});
    ASSERT_TRUE(probe.waitFor([&] { return probe.closed; }));
    EXPECT_EQ(probe.code, 4000);
    EXPECT_EQ(probe.reason, "bye");
    EXPECT_FALSE(ws.isOpen());
    ws.send(Bytes{1});  // dropped, no crash
  }
  {  // not a WebSocket server: 404 -> "Unexpected server response"
    HttpServer http;
    socket::WsClient ws("ws://localhost:" + std::to_string(http.server.port()) + "/");
    WsProbe probe;
    probe.attach(ws);
    ws.connect();
    ASSERT_TRUE(probe.waitFor([&] { return probe.closed; }));
    EXPECT_NE(probe.reason.find("Unexpected server response: HTTP/1.1 404"), std::string::npos) << probe.reason;
  }
  {  // close() while the upgrade hangs returns at once (no connect timeout wait)
    TcpServer silent([](int fd) {
      uint8_t b[1024];
      while (::recv(fd, b, sizeof b, 0) > 0) {
      }
    });
    socket::WsOptions o;
    o.connectTimeoutMs = 30'000;
    socket::WsClient ws("ws://127.0.0.1:" + std::to_string(silent.port()) + "/", o);
    WsProbe probe;
    probe.attach(ws);
    ws.connect();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    const auto t0 = std::chrono::steady_clock::now();
    ws.close();
    EXPECT_LT(std::chrono::steady_clock::now() - t0, std::chrono::seconds(2));
    EXPECT_TRUE(probe.closed);
    EXPECT_FALSE(probe.opened);
  }
  {  // the connect timeout applies to the upgrade too
    TcpServer silent([](int fd) {
      uint8_t b[1024];
      while (::recv(fd, b, sizeof b, 0) > 0) {
      }
    });
    socket::WsOptions o;
    o.connectTimeoutMs = 300;
    socket::WsClient ws("ws://127.0.0.1:" + std::to_string(silent.port()) + "/", o);
    WsProbe probe;
    probe.attach(ws);
    ws.connect();
    ASSERT_TRUE(probe.waitFor([&] { return probe.closed; }, 5000));
    EXPECT_NE(probe.reason.find("timed out"), std::string::npos) << probe.reason;
  }
}
