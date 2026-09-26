// Our WebSocket/HTTP clients vs IXWebSocket's, against the same local
// IXWebSocket servers (loopback, so this measures client overhead):
//   net_bench ours|ix ws|wss|http|https [PORT]
// With PORT, the server is an external one (bench/servers.mjs, Node) so the
// process's CPU time is the client's alone; without, an in-process
// IXWebSocket server.
// Prints one line per scenario. Run each client in its own process so the
// CPU time and peak RSS (/usr/bin/time) belong to one client.
#include <ixwebsocket/IXHttpClient.h>
#include <ixwebsocket/IXHttpServer.h>
#include <ixwebsocket/IXWebSocket.h>
#include <ixwebsocket/IXWebSocketServer.h>
#include <sys/resource.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "../tests/test_certs.h"
#include "socket/ws_client.h"
#include "utils/http.h"

using Clock = std::chrono::steady_clock;

namespace {

double cpuSeconds() {
  rusage u{};
  getrusage(RUSAGE_SELF, &u);
  return u.ru_utime.tv_sec + u.ru_stime.tv_sec + (u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1e6;
}

int freePort() {
  static int next = 19000 + (getpid() % 500) * 4;
  return next++;
}

std::string writeTemp(const std::string& name, const char* content) {
  auto p = std::filesystem::temp_directory_path() / name;
  std::ofstream(p) << content;
  return p.string();
}

ix::SocketTLSOptions serverTls() {
  ix::SocketTLSOptions o;
  o.tls = true;
  o.certFile = writeTemp("bench-cert.pem", testcerts::kLocalhostCert);
  o.keyFile = writeTemp("bench-key.pem", testcerts::kLocalhostKey);
  o.caFile = "NONE";
  return o;
}

ix::SocketTLSOptions clientTls() {
  ix::SocketTLSOptions o;
  o.caFile = writeTemp("bench-ca.pem", testcerts::kLocalhostCert);
  return o;
}

// ------------------------------------------------------------ WS clients

// A uniform face over both clients: connect, send, wait for echoes, close.
struct Client {
  virtual ~Client() = default;
  virtual bool open(int timeoutMs) = 0;
  virtual void send(const std::string& data) = 0;
  virtual void close() = 0;
  std::function<void(size_t bytes)> onMessage;
};

struct Ours final : Client {
  Ours(const std::string& url, bool tls) {
    wa::socket::WsOptions o;
    if (tls) o.tlsCaFile = testcerts::kLocalhostCert;
    ws = std::make_unique<wa::socket::WsClient>(url, o);
    ws->onOpen = [this] {
      std::lock_guard<std::mutex> lk(m);
      opened = true;
      cv.notify_all();
    };
    ws->onBytes = [this](wa::Bytes b) {
      if (onMessage) onMessage(b.size());
    };
    ws->onClose = [this](uint16_t, std::string r) {
      std::lock_guard<std::mutex> lk(m);
      closed = true;
      reason = r;
      cv.notify_all();
    };
  }
  bool open(int timeoutMs) override {
    ws->connect();
    std::unique_lock<std::mutex> lk(m);
    cv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] { return opened || closed; });
    if (!opened) std::cerr << "ours: " << reason << "\n";
    return opened;
  }
  void send(const std::string& d) override { ws->send(wa::Bytes(d.begin(), d.end())); }
  void close() override { ws->close(); }
  std::unique_ptr<wa::socket::WsClient> ws;
  std::mutex m;
  std::condition_variable cv;
  bool opened = false, closed = false;
  std::string reason;
};

struct Ix final : Client {
  Ix(const std::string& url, bool tls) {
    ws.setUrl(url);
    ws.disableAutomaticReconnection();
    if (tls) ws.setTLSOptions(clientTls());
    ws.setOnMessageCallback([this](const ix::WebSocketMessagePtr& msg) {
      if (msg->type == ix::WebSocketMessageType::Open) {
        std::lock_guard<std::mutex> lk(m);
        opened = true;
        cv.notify_all();
      } else if (msg->type == ix::WebSocketMessageType::Message) {
        if (onMessage) onMessage(msg->str.size());
      } else if (msg->type == ix::WebSocketMessageType::Close || msg->type == ix::WebSocketMessageType::Error) {
        std::lock_guard<std::mutex> lk(m);
        closed = true;
        if (msg->type == ix::WebSocketMessageType::Error) reason = msg->errorInfo.reason;
        cv.notify_all();
      }
    });
  }
  bool open(int timeoutMs) override {
    ws.start();
    std::unique_lock<std::mutex> lk(m);
    cv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] { return opened || closed; });
    if (!opened) std::cerr << "ix: " << reason << "\n";
    return opened;
  }
  void send(const std::string& d) override { ws.sendBinary(d); }
  void close() override { ws.stop(); }
  ix::WebSocket ws;
  std::mutex m;
  std::condition_variable cv;
  bool opened = false, closed = false;
  std::string reason;
};

std::unique_ptr<Client> makeClient(bool ours, const std::string& url, bool tls) {
  if (ours) return std::make_unique<Ours>(url, tls);
  return std::make_unique<Ix>(url, tls);
}

void report(const std::string& what, double value, const std::string& unit, double cpu) {
  std::printf("%-34s %12.2f %-6s cpu %.2fs\n", what.c_str(), value, unit.c_str(), cpu);
  std::fflush(stdout);
}

double percentile(std::vector<double> v, double p) {
  std::sort(v.begin(), v.end());
  return v[std::min(v.size() - 1, static_cast<size_t>(p * v.size()))];
}

void wsBench(bool ours, bool tls, int externalPort) {
  const int port = externalPort ? externalPort : freePort();
  ix::WebSocketServer server(externalPort ? freePort() : port, "127.0.0.1");
  if (tls) server.setTLSOptions(serverTls());
  server.setOnClientMessageCallback(
      [](std::shared_ptr<ix::ConnectionState>, ix::WebSocket& ws, const ix::WebSocketMessagePtr& msg) {
        if (msg->type == ix::WebSocketMessageType::Message) ws.sendBinary(msg->str);
      });
  if (!externalPort) {
    if (!server.listen().first) throw std::runtime_error("listen");
    server.start();
  }
  const std::string url = std::string(tls ? "wss" : "ws") + "://localhost:" + std::to_string(port) + "/";
  const std::string tag = std::string(tls ? "wss" : "ws");

  // 1) connect + upgrade (+ TLS handshake), 30 times
  {
    std::vector<double> ms;
    const double cpu0 = cpuSeconds();
    for (int i = 0; i < 30; ++i) {
      auto c = makeClient(ours, url, tls);
      const auto t0 = Clock::now();
      if (!c->open(10000)) return;
      ms.push_back(std::chrono::duration<double, std::milli>(Clock::now() - t0).count());
      c->close();
    }
    report(tag + " connect (median)", percentile(ms, 0.5), "ms", cpuSeconds() - cpu0);
  }

  auto c = makeClient(ours, url, tls);
  std::mutex m;
  std::condition_variable cv;
  size_t received = 0, receivedBytes = 0;
  c->onMessage = [&](size_t n) {
    std::lock_guard<std::mutex> lk(m);
    ++received;
    receivedBytes += n;
    cv.notify_all();
  };
  if (!c->open(10000)) return;
  auto waitFor = [&](size_t count) {
    std::unique_lock<std::mutex> lk(m);
    return cv.wait_for(lk, std::chrono::seconds(60), [&] { return received >= count; });
  };

  // 2) round trips of 64 bytes, one at a time (latency)
  {
    const std::string msg(64, 'x');
    std::vector<double> us;
    const double cpu0 = cpuSeconds();
    for (int i = 0; i < 3000; ++i) {
      const auto t0 = Clock::now();
      const size_t want = received + 1;
      c->send(msg);
      if (!waitFor(want)) return;
      us.push_back(std::chrono::duration<double, std::micro>(Clock::now() - t0).count());
    }
    report(tag + " rtt 64B p50", percentile(us, 0.5), "us", cpuSeconds() - cpu0);
    report(tag + " rtt 64B p99", percentile(us, 0.99), "us", 0);
  }

  // 3) throughput: pipelined echoes
  for (auto [size, count] : {std::pair<size_t, int>{1024, 20000}, {64 * 1024, 2000}, {1024 * 1024, 200}}) {
    const std::string msg(size, 'y');
    const double cpu0 = cpuSeconds();
    const auto t0 = Clock::now();
    const size_t want = received + count;
    for (int i = 0; i < count; ++i) c->send(msg);
    if (!waitFor(want)) {
      std::cerr << "timeout at " << received << "/" << want << "\n";
      return;
    }
    const double secs = std::chrono::duration<double>(Clock::now() - t0).count();
    const double mb = 2.0 * size * count / (1024.0 * 1024.0);  // both directions
    report(tag + " echo " + std::to_string(size / 1024) + "KiB x" + std::to_string(count), mb / secs, "MiB/s",
           cpuSeconds() - cpu0);
  }
  c->close();
  server.stop();
}

// ---------------------------------------------------------------- HTTP

void httpBench(bool ours, bool tls, int externalPort) {
  const int port = externalPort ? externalPort : freePort();
  ix::HttpServer server(externalPort ? freePort() : port, "127.0.0.1");
  if (tls) server.setTLSOptions(serverTls());
  const std::string big(64 * 1024 * 1024, 'z'), small(1024, 's');
  server.setOnConnectionCallback([&](ix::HttpRequestPtr req, std::shared_ptr<ix::ConnectionState>) {
    const std::string& body = req->uri == "/big" ? big : req->uri == "/upload" ? std::string("{}") : small;
    return std::make_shared<ix::HttpResponse>(200, "OK", ix::HttpErrorCode::Ok, ix::WebSocketHttpHeaders{}, body);
  });
  if (!externalPort) {
    if (!server.listen().first) throw std::runtime_error("listen");
    server.start();
  }
  const std::string base = std::string(tls ? "https" : "http") + "://localhost:" + std::to_string(port);
  const std::string tag = tls ? "https" : "http";

  auto get = [&](const std::string& path, bool stream) -> size_t {
    if (ours) {
      wa::utils::HttpOptions o;
      o.tlsCaFile = testcerts::kLocalhostCert;
      size_t n = 0;
      auto r = stream ? wa::utils::httpRequest("GET", base + path, "", o, [&](const std::string& c) { n += c.size(); })
                      : wa::utils::httpRequest("GET", base + path, "", o);
      return r.status == 200 ? (stream ? n : r.body.size()) : 0;
    }
    ix::HttpClient client;
    if (tls) client.setTLSOptions(clientTls());
    auto a = client.createRequest();
    a->compress = false;
    size_t n = 0;
    if (stream) a->onChunkCallback = [&](const std::string& c) { n += c.size(); };
    auto r = client.get(base + path, a);
    return r && r->statusCode == 200 ? (stream ? n : r->body.size()) : 0;
  };
  auto post = [&](const std::string& body) -> bool {
    if (ours) {
      wa::utils::HttpOptions o;
      o.tlsCaFile = testcerts::kLocalhostCert;
      o.headers["Content-Type"] = "application/octet-stream";
      return wa::utils::httpRequest("POST", base + "/upload", body, o).status == 200;
    }
    ix::HttpClient client;
    if (tls) client.setTLSOptions(clientTls());
    auto a = client.createRequest();
    a->compress = false;
    a->extraHeaders["Content-Type"] = "application/octet-stream";
    auto r = client.post(base + "/upload", body, a);
    return r && r->statusCode == 200;
  };

  {
    const double cpu0 = cpuSeconds();
    const auto t0 = Clock::now();
    for (int i = 0; i < 300; ++i)
      if (get("/small", false) != small.size()) return (void)(std::cerr << "small GET failed\n");
    const double secs = std::chrono::duration<double>(Clock::now() - t0).count();
    report(tag + " GET 1KiB x300", 300 / secs, "req/s", cpuSeconds() - cpu0);
  }
  for (bool stream : {false, true}) {
    const double cpu0 = cpuSeconds();
    const auto t0 = Clock::now();
    if (get("/big", stream) != big.size()) return (void)(std::cerr << "big GET failed\n");
    const double secs = std::chrono::duration<double>(Clock::now() - t0).count();
    report(tag + " GET 64MiB" + (stream ? " streamed" : " buffered"), 64 / secs, "MiB/s", cpuSeconds() - cpu0);
  }
  {
    const std::string body(32 * 1024 * 1024, 'u');
    const double cpu0 = cpuSeconds();
    const auto t0 = Clock::now();
    if (!post(body)) return (void)(std::cerr << "POST failed\n");
    const double secs = std::chrono::duration<double>(Clock::now() - t0).count();
    report(tag + " POST 32MiB", 32 / secs, "MiB/s", cpuSeconds() - cpu0);
  }
  server.stop();
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 3) {
    std::cerr << "usage: net_bench ours|ix ws|wss|http|https\n";
    return 2;
  }
  const bool ours = std::string(argv[1]) == "ours";
  const std::string what = argv[2];
  std::printf("== %s %s\n", argv[1], argv[2]);
  const int ext = argc > 3 ? std::atoi(argv[3]) : 0;
  if (what == "ws" || what == "wss") wsBench(ours, what == "wss", ext);
  else httpBench(ours, what == "https", ext);
  rusage u{};
  getrusage(RUSAGE_SELF, &u);
  std::printf("%-34s %12ld KiB   cpu %.2fs total\n", "peak RSS (process)", u.ru_maxrss, cpuSeconds());
  return 0;
}
