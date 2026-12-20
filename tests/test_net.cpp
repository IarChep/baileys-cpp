// Networking: URL parsing, the HTTP client, the WebSocket client, TLS
// verification and every proxy kind, against local servers (IXWebSocket's
// WebSocket server as an independent implementation, plus hand-written
// HTTP servers and proxies in net_test_util.h).
#include <gtest/gtest.h>
#include <ixwebsocket/IXWebSocketServer.h>
#include <mbedtls/sha1.h>
#include <zlib.h>

#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <fstream>

#include "net/net.h"
#include "net/sockets.h"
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

  std::atomic<bool> closeAfterOne{false};  // a server that drops idle connections at once

  // Several requests per connection while the client asks for keep-alive.
  void serve(Conn& c) {
    while (serveOne(c) && !closeAfterOne) {
    }
  }

  bool serveOne(Conn& c) {
    const std::string head = c.readHead();
    if (head.empty()) return false;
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
      c.writeAll("HTTP/1.1 " + status + "\r\nContent-Length: " + std::to_string(b.size()) + "\r\n" + extra + "\r\n" +
                 b);
    };
    if (path == "/length") {
      respond("200 OK", "X-Test: yes\r\n", "hello length");
    } else if (path == "/chunked") {
      c.writeAll(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n1\r\n \r\n5\r\nchunk\r\n0\r\n"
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
    } else if (path == "/lower") {  // HTTP/1.0, lower-case names, body until close
      c.writeAll("HTTP/1.0 200 OK\r\ncontent-type: text/plain\r\nx-dup: a\r\nX-Dup: b\r\n\r\nlower-case");
    } else if (path == "/both") {  // Transfer-Encoding wins over Content-Length (RFC 9112 6.3)
      c.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
    } else if (path == "/silent") {
      uint8_t b;
      c.read(&b, 1);  // never answers
    } else {
      respond("404 Not Found", "", "nope");
    }
    return head.find("Connection: keep-alive") != std::string::npos && path != "/eof" && path != "/lower";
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
        nettest::closeSock(up);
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

  EXPECT_THROW((void)net::parseUrl("no-scheme"), net::NetError);
  EXPECT_THROW((void)net::parseUrl("http://:80/"), net::NetError);
  EXPECT_THROW((void)net::parseUrl("http://h:99999/"), net::NetError);
  EXPECT_THROW((void)net::parseUrl("ftp://h/"), net::NetError);  // no default port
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
    EXPECT_NE(s.app.lastHead.find("Accept: */*\r\n"), std::string::npos);
    EXPECT_EQ(s.app.lastHead.find("Content-Length"), std::string::npos);  // GET without a body
    EXPECT_EQ(s.app.lastHead.find("Content-Type"), std::string::npos);
    EXPECT_EQ(s.app.lastHead.rfind("GET /length HTTP/1.1\r\n", 0), 0u);
  }
  r = get(s.url("/lower"));
  EXPECT_EQ(r.status, 200);
  EXPECT_EQ(r.body, "lower-case");
  EXPECT_EQ(r.headers["Content-Type"], "text/plain");  // names are case-insensitive
  EXPECT_EQ(r.headers["X-DUP"], "a, b");               // repeated fields join
  EXPECT_EQ(get(s.url("/both")).body, "hello");
  r = utils::httpRequest("HEAD", s.url("/length"), "", {});
  EXPECT_EQ(r.status, 200);
  EXPECT_TRUE(r.body.empty());  // Content-Length describes the GET body
  r = get(s.url("/length?a=1&b=%20#frag"));
  {
    std::lock_guard<std::mutex> lk(s.app.m);
    EXPECT_EQ(s.app.lastHead.rfind("GET /length?a=1&b=%20 HTTP/1.1\r\n", 0), 0u);  // no fragment on the wire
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

TEST(Net, HttpKeepAliveReusesTheConnection) {
  HttpServer s;
  utils::HttpOptions o;
  o.keepAlive = true;
  for (int i = 0; i < 3; ++i) {
    const auto r = get(s.url("/length", "127.0.0.1"), o);
    EXPECT_EQ(r.status, 200);
    EXPECT_EQ(r.body, "hello length");
  }
  EXPECT_EQ(get(s.url("/chunked", "127.0.0.1"), o).body, "hello chunk");
  EXPECT_EQ(s.server.connections(), 1);  // one TCP connection (with TLS: one handshake)
}

TEST(Net, HttpWithoutKeepAliveClosesEachTime) {
  HttpServer s;
  for (int i = 0; i < 3; ++i) EXPECT_EQ(get(s.url("/length", "127.0.0.1")).body, "hello length");
  EXPECT_EQ(s.server.connections(), 3);
}

TEST(Net, HttpKeepAliveSurvivesAServerThatClosed) {
  HttpServer s;
  s.app.closeAfterOne = true;
  utils::HttpOptions o;
  o.keepAlive = true;
  EXPECT_EQ(get(s.url("/length", "127.0.0.1"), o).body, "hello length");
  std::this_thread::sleep_for(std::chrono::milliseconds(50));  // the server's close arrives
  EXPECT_EQ(get(s.url("/length", "127.0.0.1"), o).body, "hello length");
  EXPECT_EQ(s.server.connections(), 2);
}

TEST(Net, HttpKeepAliveRetriesARacedClose) {
  HttpServer s;
  s.app.closeAfterOne = true;
  utils::HttpOptions o;
  o.keepAlive = true;
  for (int i = 0; i < 20; ++i) EXPECT_EQ(get(s.url("/length", "127.0.0.1"), o).body, "hello length");  // no pause
}

TEST(Net, HttpKeepAliveNotReusedAfterConnectionClose) {
  HttpServer s;
  utils::HttpOptions o;
  o.keepAlive = true;
  EXPECT_EQ(get(s.url("/eof", "127.0.0.1"), o).body, "until the end");
  EXPECT_EQ(get(s.url("/length", "127.0.0.1"), o).body, "hello length");
  EXPECT_EQ(s.server.connections(), 2);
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

  // IP address hosts: no SNI (RFC 6066), the address is matched against the
  // certificate's iPAddress SAN after the handshake
  EXPECT_EQ(get(s.url("/length", "127.0.0.1")).status, 200);
  r = get(other.url("/length", "127.0.0.1"), otherCa);  // no IP SAN
  EXPECT_EQ(r.status, 0);
  EXPECT_NE(r.error.find("certificate verification failed"), std::string::npos) << r.error;
  r = get(s.url("/length", "127.0.0.1"), wrongCa);  // wrong chain
  EXPECT_EQ(r.status, 0);
  EXPECT_NE(r.error.find("failed"), std::string::npos) << r.error;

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

// ============================================================ connect: race, remembered address, stalls

// A loopback port nothing listens on: a connect to it is refused at once.
uint16_t refusingPort() {
  TcpServer s([](int) {});
  return s.port();  // closed again when `s` goes
}

net::sock::Address loopback(uint16_t port) {
  net::sock::Address a = *net::sock::parseIp("127.0.0.1");
  a.port = port;
  return a;
}

#ifdef __linux__
// A listener whose accept queue is full: Linux drops the SYNs that follow, so a connect to it
// neither succeeds nor fails - an address on a dead route, as far as the client can tell.
struct Blackhole {
  Blackhole() {
    fd = static_cast<int>(::socket(AF_INET, SOCK_STREAM, 0));
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a);
    ::listen(fd, 0);
    socklen_t len = sizeof a;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
    port = ntohs(a.sin_port);
    filler = static_cast<int>(::socket(AF_INET, SOCK_STREAM, 0));  // takes the one place in the queue
    ::connect(filler, reinterpret_cast<sockaddr*>(&a), sizeof a);
  }
  ~Blackhole() {
    nettest::closeSock(filler);
    nettest::closeSock(fd);
  }
  int fd = -1, filler = -1;
  uint16_t port = 0;
};
#endif

int msSince(net::Clock::time_point t) {
  return static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(net::Clock::now() - t).count());
}

// A refused address costs nothing: the next one is dialled at once.
TEST(Net, ConnectFirstMovesOnFromARefusal) {
  TcpServer s([](int) {});
  size_t winner = 9;
  const auto began = net::Clock::now();
  auto st = net::connectFirst({loopback(refusingPort()), loopback(s.port())}, net::deadlineIn(5000), &winner);
  ASSERT_TRUE(st != nullptr);
  EXPECT_EQ(winner, 1u);
  EXPECT_LT(msSince(began), 2000);
  EXPECT_THROW((void)net::connectFirst({loopback(refusingPort())}, net::deadlineIn(5000)), net::NetError);
}

#ifdef __linux__
// An address that never answers holds the race for 250 ms, not for the deadline (RFC 8305).
TEST(Net, ConnectFirstDoesNotWaitOutADeadAddress) {
  Blackhole dead;
  TcpServer s([](int) {});
  size_t winner = 9;
  const auto began = net::Clock::now();
  auto st = net::connectFirst({loopback(dead.port), loopback(s.port())}, net::deadlineIn(10000), &winner);
  ASSERT_TRUE(st != nullptr);
  EXPECT_EQ(winner, 1u);
  EXPECT_GE(msSince(began), 200);  // the second waited its turn
  EXPECT_LT(msSince(began), 3000);
}

// Only dead addresses: NetTimeout at the deadline, so a caller can tell a stall from a refusal.
TEST(Net, ConnectFirstTimesOutAsNetTimeout) {
  Blackhole dead;
  const auto began = net::Clock::now();
  EXPECT_THROW((void)net::connectFirst({loopback(dead.port)}, net::deadlineIn(400)), net::NetTimeout);
  EXPECT_GE(msSince(began), 350);
  EXPECT_LT(msSince(began), 3000);
}
#endif

// A remembered address is dialled without asking DNS: a name that cannot resolve still connects.
TEST(Net, RememberedAddressSkipsDns) {
  TcpServer s([](int) {});
  auto cache = utils::makeMemoryCacheStore<std::string>(std::chrono::hours(1));
  cache->set("remembered.invalid", "127.0.0.1");
  net::ConnectOptions co;
  co.addressCache = cache;
  net::ConnectTimes t;
  auto st = net::connect("remembered.invalid", s.port(), false, co, net::deadlineIn(5000), &t);
  ASSERT_TRUE(st != nullptr);
  EXPECT_EQ(t.dnsMs, 0);
  EXPECT_GE(t.tcpMs, 0);
  EXPECT_EQ(t.tlsMs, -1);
  EXPECT_EQ(cache->get("remembered.invalid"), std::optional<std::string>("127.0.0.1"));
}

// A remembered address that does not answer, or is not an address at all, gives way to the
// lookup; what answers is remembered. A literal host is never stored.
TEST(Net, BadRememberedAddressFallsBackToDns) {
  TcpServer s([](int) {});
  for (const char* bad : {"127.0.0.9", "not an address"}) {  // 127.0.0.9: nothing listens, refused
    auto cache = utils::makeMemoryCacheStore<std::string>(std::chrono::hours(1));
    cache->set("localhost", bad);
    net::ConnectOptions co;
    co.addressCache = cache;
    net::ConnectTimes t;
    auto st = net::connect("localhost", s.port(), false, co, net::deadlineIn(10000), &t);
    ASSERT_TRUE(st != nullptr) << bad;
    EXPECT_GE(t.dnsMs, 0) << bad;
    EXPECT_EQ(cache->get("localhost"), std::optional<std::string>("127.0.0.1")) << bad;
  }
  auto cache = utils::makeMemoryCacheStore<std::string>(std::chrono::hours(1));
  net::ConnectOptions co;
  co.addressCache = cache;
  (void)net::connect("127.0.0.1", s.port(), false, co, net::deadlineIn(5000));
  EXPECT_FALSE(cache->get("127.0.0.1"));
}

// ConnectOptions::ipFamily: only that IP version is dialled. A literal of the other one fails
// before any packet, a remembered address of the other one is passed over, and SOCKS4 (IPv4 in
// its request) is refused for IPv6 unless the proxy resolves the name (socks4a).
TEST(Net, IpFamilyLimitsTheAddresses) {
  TcpServer s([](int) {});  // IPv4 loopback only
  auto cache = utils::makeMemoryCacheStore<std::string>(std::chrono::hours(1));
  net::ConnectOptions co;
  co.addressCache = cache;
  co.ipFamily = net::IpFamily::V4;
  EXPECT_TRUE(net::connect("127.0.0.1", s.port(), false, co, net::deadlineIn(5000)) != nullptr);
  EXPECT_TRUE(net::connect("localhost", s.port(), false, co, net::deadlineIn(5000)) != nullptr);
  EXPECT_EQ(cache->get("localhost"), std::optional<std::string>("127.0.0.1"));

  co.ipFamily = net::IpFamily::V6;
  try {
    (void)net::connect("127.0.0.1", s.port(), false, co, net::deadlineIn(5000));
    ADD_FAILURE() << "an IPv4 literal connected under V6";
  } catch (const net::NetError& e) {
    EXPECT_NE(std::string(e.what()).find("only IPv6"), std::string::npos) << e.what();
  }
  cache->set("remembered.invalid", "127.0.0.1");  // IPv4: not dialled under V6, and the name does not resolve
  EXPECT_THROW((void)net::connect("remembered.invalid", s.port(), false, co, net::deadlineIn(5000)), net::NetError);
  co.ipFamily = net::IpFamily::V4;
  EXPECT_TRUE(net::connect("remembered.invalid", s.port(), false, co, net::deadlineIn(5000)) != nullptr);

  co.ipFamily = net::IpFamily::V6;
  co.proxy = "socks4://127.0.0.1:" + std::to_string(s.port());
  try {
    (void)net::connect("example.com", 443, false, co, net::deadlineIn(5000));
    ADD_FAILURE() << "SOCKS4 used under V6";
  } catch (const net::NetError& e) {
    EXPECT_NE(std::string(e.what()).find("SOCKS4 carries IPv4 only"), std::string::npos) << e.what();
  }
}

// A server that accepts and never answers the upgrade: each attempt is given up after its
// WsOptions::connectAttemptMs and begun again on a new connection; the last has the rest.
TEST(Net, StalledWebSocketConnectIsTriedAgain) {
  TcpServer silent([](int fd) {
    char b;
    while (::recv(fd, &b, 1, 0) > 0) {  // reads the request, answers nothing, holds the connection
    }
  });
  socket::WsOptions o;
  o.connectTimeoutMs = 1500;
  o.connectAttemptMs = {300, 300};
  socket::WsClient ws("ws://127.0.0.1:" + std::to_string(silent.port()) + "/", o);
  WsProbe probe;
  probe.attach(ws);
  const auto began = net::Clock::now();
  ws.connect();
  ASSERT_TRUE(probe.waitFor([&] { return probe.closed; }, 10000));
  EXPECT_FALSE(probe.opened);
  EXPECT_GE(msSince(began), 1400);  // the last attempt waited out the deadline
  const socket::WsClient::ConnectTimes t = ws.connectTimes();
  EXPECT_EQ(t.attempts, 3);
  EXPECT_GE(t.tcpMs, 0);
  EXPECT_EQ(t.upgradeMs, -1);
  EXPECT_EQ(silent.connections(), 3);
}

// A refusal is no stall: the connect fails at once, without another attempt.
TEST(Net, RefusedWebSocketConnectIsNotRepeated) {
  socket::WsOptions o;
  o.connectTimeoutMs = 5000;
  socket::WsClient ws("ws://127.0.0.1:" + std::to_string(refusingPort()) + "/", o);
  WsProbe probe;
  probe.attach(ws);
  ws.connect();
  ASSERT_TRUE(probe.waitFor([&] { return probe.closed; }, 5000));
  EXPECT_EQ(ws.connectTimes().attempts, 1);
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
      while (nettest::recvSome(fd, b, sizeof b) > 0) {}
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
      while (nettest::recvSome(fd, b, sizeof b) > 0) {}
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

// ======================================== RFC 6455 conformance (scripted)

namespace {

std::string frame(uint8_t opcode, const std::string& payload, bool fin = true, uint8_t rsv = 0, bool mask = false) {
  std::string f;
  f.push_back(static_cast<char>((fin ? 0x80 : 0) | (rsv << 4) | opcode));
  const uint8_t m = mask ? 0x80 : 0;
  if (payload.size() < 126) {
    f.push_back(static_cast<char>(m | payload.size()));
  } else if (payload.size() <= 0xffff) {
    f.push_back(static_cast<char>(m | 126));
    f.push_back(static_cast<char>(payload.size() >> 8));
    f.push_back(static_cast<char>(payload.size() & 0xff));
  } else {
    f.push_back(static_cast<char>(m | 127));
    for (int i = 7; i >= 0; --i) f.push_back(static_cast<char>((uint64_t(payload.size()) >> (8 * i)) & 0xff));
  }
  if (mask) f += std::string("\0\0\0\0", 4);  // zero key: payload unchanged
  return f + payload;
}
std::string closePayload(uint16_t code, const std::string& reason = "") {
  return std::string{static_cast<char>(code >> 8), static_cast<char>(code & 0xff)} + reason;
}

struct ClientFrame {
  bool fin;
  uint8_t opcode;
  bool masked;
  std::string payload;  // unmasked
};

// Accepts one WebSocket client, answers the upgrade with `response` (or a
// valid one), sends `script`, then records the client's frames until it
// closes the connection or sends a close frame.
struct ScriptedServer {
  ScriptedServer(std::string script, std::function<std::string(const std::string& accept)> response = {},
                 bool bytewise = false)
      : server([this, script, response, bytewise](int fd) {
          Conn c(fd);
          const std::string head = c.readHead();
          const size_t k = head.find("Sec-WebSocket-Key: ");
          if (k == std::string::npos) return;
          const std::string key = head.substr(k + 19, head.find("\r\n", k) - k - 19);
          const std::string in = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
          unsigned char digest[20];
          mbedtls_sha1(reinterpret_cast<const unsigned char*>(in.data()), in.size(), digest);
          const std::string accept = base64Encode(Bytes(digest, digest + 20));
          std::string reply = response
                                  ? response(accept)
                                  : "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                    "Sec-WebSocket-Accept: " +
                                        accept + "\r\n\r\n";
          reply += script;  // frames in the same write as the 101
          if (bytewise) {
            for (char ch : reply) {
              c.writeAll(reinterpret_cast<const uint8_t*>(&ch), 1);
              std::this_thread::sleep_for(std::chrono::microseconds(50));
            }
          } else {
            c.writeAll(reply);
          }
          for (;;) {
            uint8_t h[2];
            if (!c.readExact(h, 2)) break;
            uint64_t len = h[1] & 0x7f;
            if (len == 126 || len == 127) {
              uint8_t ext[8];
              const size_t n = len == 126 ? 2 : 8;
              if (!c.readExact(ext, n)) break;
              len = 0;
              for (size_t i = 0; i < n; ++i) len = (len << 8) | ext[i];
            }
            uint8_t key4[4] = {0, 0, 0, 0};
            if ((h[1] & 0x80) && !c.readExact(key4, 4)) break;
            std::string p(len, '\0');
            if (!c.readExact(reinterpret_cast<uint8_t*>(p.data()), len)) break;
            for (size_t i = 0; i < p.size(); ++i) p[i] = static_cast<char>(p[i] ^ key4[i % 4]);
            std::lock_guard<std::mutex> lk(m);
            frames.push_back({(h[0] & 0x80) != 0, static_cast<uint8_t>(h[0] & 0x0f), (h[1] & 0x80) != 0, p});
            if ((h[0] & 0x0f) == 0x8) break;  // the client's close ends the script
          }
          std::lock_guard<std::mutex> lk(m);
          done = true;
          cv.notify_all();
        }) {}
  std::string url() const { return "ws://127.0.0.1:" + std::to_string(server.port()) + "/"; }
  // The client's frames, once the server side is done reading.
  std::vector<ClientFrame> clientFrames() {
    std::unique_lock<std::mutex> lk(m);
    cv.wait_for(lk, std::chrono::seconds(5), [&] { return done; });
    return frames;
  }
  std::mutex m;
  std::condition_variable cv;
  bool done = false;
  std::vector<ClientFrame> frames;
  TcpServer server;
};

// Connects, waits for onClose, returns the probe.
std::unique_ptr<WsProbe> runScript(ScriptedServer& s, int ms = 5000) {
  auto probe = std::make_unique<WsProbe>();
  socket::WsClient ws(s.url());
  probe->attach(ws);
  ws.connect();
  probe->waitFor([&] { return probe->closed; }, ms);
  ws.close();
  return probe;
}

}  // namespace

TEST(WebSocketRfc, FragmentsPingsAndLengthBoundaries) {
  std::string script = frame(0x2, "ab", false) + frame(0x9, "p1") + frame(0x0, "cd", false) + frame(0x0, "ef");
  const std::vector<size_t> sizes = {0, 125, 126, 65535, 65536};
  for (size_t n : sizes) script += frame(0x2, std::string(n, static_cast<char>('a' + n % 26)));
  script += frame(0x1, "h\xC3\xA9llo \xF0\x9F\x98\x80");  // valid UTF-8 text
  script += frame(0x8, closePayload(1001, "going away"));
  ScriptedServer s(script);
  auto p = runScript(s);
  ASSERT_TRUE(p->closed);
  ASSERT_EQ(p->messages.size(), 2 + sizes.size());
  EXPECT_EQ(std::string(p->messages[0].begin(), p->messages[0].end()), "abcdef");  // one message, ping in between
  for (size_t i = 0; i < sizes.size(); ++i)
    EXPECT_EQ(p->messages[1 + i], Bytes(sizes[i], static_cast<uint8_t>('a' + sizes[i] % 26))) << sizes[i];
  EXPECT_EQ(p->code, 1001);
  EXPECT_EQ(p->reason, "going away");
  const auto frames = s.clientFrames();
  ASSERT_EQ(frames.size(), 2u);
  EXPECT_EQ(frames[0].opcode, 0xA);  // pong, same payload
  EXPECT_EQ(frames[0].payload, "p1");
  EXPECT_EQ(frames[1].opcode, 0x8);  // close echoes the code
  EXPECT_EQ(frames[1].payload, closePayload(1001));
  for (const auto& f : frames) {
    EXPECT_TRUE(f.masked);
    EXPECT_TRUE(f.fin);
  }
}

TEST(WebSocketRfc, SplitDeliveryAndEmptyClose) {
  // every byte in its own TCP write, and a close without a status code
  ScriptedServer s(frame(0x2, std::string(300, 'x')) + frame(0x8, ""), {}, /*bytewise=*/true);
  // ~440 one-byte writes: Windows rounds the 50 us pause up to its timer tick
  // (~15.6 ms), so the script takes ~7 s there.
  auto p = runScript(s, 20000);
  ASSERT_EQ(p->messages.size(), 1u) << p->code << " " << p->reason;
  EXPECT_EQ(p->messages[0], Bytes(300, 'x'));
  EXPECT_EQ(p->code, 1005);
  const auto frames = s.clientFrames();
  ASSERT_EQ(frames.size(), 1u);
  EXPECT_EQ(frames[0].opcode, 0x8);
  EXPECT_EQ(frames[0].payload, "");  // no code back either
}

TEST(WebSocketRfc, ProtocolErrorsFailTheConnection) {
  struct Case {
    const char* name;
    std::string script;
    uint16_t code;
  };
  const std::vector<Case> cases = {
      {"rsv bit", frame(0x2, "x", true, 4), 1002},
      {"masked server frame", frame(0x2, "x", true, 0, true), 1002},
      {"unknown data opcode", frame(0x3, "x"), 1002},
      {"unknown control opcode", frame(0xB, "x"), 1002},
      {"fragmented ping", frame(0x9, "x", false), 1002},
      {"ping over 125 bytes", frame(0x9, std::string(126, 'p')), 1002},
      {"continuation without start", frame(0x0, "x"), 1002},
      {"data frame inside a fragmented message", frame(0x2, "a", false) + frame(0x2, "b"), 1002},
      {"close with 1 byte", frame(0x8, "x"), 1002},
      {"close code 1005 on the wire", frame(0x8, closePayload(1005)), 1002},
      {"close code 999", frame(0x8, closePayload(999)), 1002},
      {"close reason not UTF-8", frame(0x8, closePayload(1000, "\xFF")), 1007},
      {"text not UTF-8", frame(0x1, "ok\xC3"), 1007},
      {"text with a surrogate", frame(0x1, "\xED\xA0\x80"), 1007},
      {"fragmented text split inside a character is fine, broken at the end is not",
       frame(0x1, "\xC3", false) + frame(0x0, "\xA9") + frame(0x1, "\xC3", false) + frame(0x0, "x"), 1007},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    ScriptedServer s(c.script);
    auto p = runScript(s);
    ASSERT_TRUE(p->closed);
    EXPECT_EQ(p->code, c.code) << p->reason;
    const auto frames = s.clientFrames();
    ASSERT_FALSE(frames.empty());
    EXPECT_EQ(frames.back().opcode, 0x8);
    EXPECT_EQ(frames.back().payload.substr(0, 2), closePayload(c.code));
  }
}

TEST(WebSocketRfc, HandshakeIsValidated) {
  struct Case {
    const char* name;
    std::function<std::string(const std::string&)> response;
    const char* error;
  };
  const std::vector<Case> cases = {
      {"wrong accept",
       [](const std::string&) {
         return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n";
       },
       "Sec-WebSocket-Accept"},
      {"no Connection: Upgrade",
       [](const std::string& a) {
         return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: " + a + "\r\n\r\n";
       },
       "Connection"},
      {"extension not offered",
       [](const std::string& a) {
         return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Accept: " +
                a + "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n";
       },
       "unrequested extension"},
      {"subprotocol not offered",
       [](const std::string& a) {
         return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Accept: " +
                a + "\r\nSec-WebSocket-Protocol: chat\r\n\r\n";
       },
       "unrequested subprotocol"},
      {"not 101", [](const std::string&) { return std::string("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"); },
       "Unexpected server response: HTTP/1.1 403"},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.name);
    ScriptedServer s("", c.response);
    auto p = runScript(s);
    ASSERT_TRUE(p->closed);
    EXPECT_FALSE(p->opened);
    EXPECT_EQ(p->code, 1006);
    EXPECT_NE(p->reason.find(c.error), std::string::npos) << p->reason;
  }
  // header names and values are case-insensitive where RFC 6455 says so
  ScriptedServer relaxed(frame(0x8, closePayload(1000)), [](const std::string& a) {
    return "HTTP/1.1 101 Switching Protocols\r\nupgrade: WebSocket\r\nconnection: keep-alive, UPGRADE\r\n"
           "sec-websocket-accept: " +
           a + "\r\n\r\n";
  });
  auto p = runScript(relaxed);
  EXPECT_TRUE(p->opened) << p->reason;
  EXPECT_EQ(p->code, 1000);
}
