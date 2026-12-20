#pragma once
#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "common.h"
#include "logger.h"
#include "net/net.h"
#include "utils/cache_store.h"

namespace wa::net {
class Stream;
enum class Io;
}  // namespace wa::net

namespace wa::socket {

// CA bundle for TLS peer verification. mbedTLS cannot read the OS trust
// store, so it needs a PEM file (or PEM text). `configured` wins when
// non-empty ("NONE" disables verification); otherwise the usual Linux/BSD
// bundle paths are probed. Throws if nothing is found.
std::string resolveTlsCaFile(const std::string& configured);

struct WsOptions {
  std::string tlsCaFile;  // for wss:// (see resolveTlsCaFile; "" = system bundle)
  // Baileys' `agent`: proxy URL (http, https, socks4(a), socks5(h); see
  // net::ConnectOptions). Empty = direct.
  std::string proxy;
  std::string origin;                          // Origin header (Baileys: https://web.whatsapp.com)
  std::map<std::string, std::string> headers;  // extra handshake headers
  int connectTimeoutMs = 20'000;               // TCP + proxy + TLS + upgrade
  // A mobile link now and then stalls one step of a connect (the TCP connect, the TLS handshake,
  // the upgrade) for 4-9 s - a lost packet and its slow retransmission - where the whole connect
  // takes about 1.5 s. An attempt that times out (a refusal does not) is given up after these
  // and begun again on a new connection, which does not wait for the old one's retransmits; the
  // attempt after the last has what is left of connectTimeoutMs, so a slow but working link is
  // not made worse. Empty: one attempt.
  std::vector<int> connectAttemptMs{5'000, 6'000};
  // host -> the address that answered last time (net::AddressCache); unset = the process's.
  std::shared_ptr<utils::CacheStore<std::string>> addressCache;
  net::IpFamily ipFamily = net::IpFamily::Any;  // IPv4/IPv6 only (net::IpFamily)
  log::Sink logger;                            // what the I/O thread (and the callbacks on it) log; empty = global
};

// Binary WebSocket client (RFC 6455) of the socket: one I/O thread per
// connection that connects (optionally through a proxy), upgrades, then
// reads frames and writes queued ones. No reconnection: Baileys reconnects
// with a new socket.
//
// THREADING: onOpen/onBytes/onClose run on the I/O thread. onClose fires
// exactly once per connect(): after a close frame, a network error or
// close(). send() and close() may be called from any thread.
class WsClient {
 public:
  explicit WsClient(std::string url, WsOptions opts = {});
  ~WsClient();  // close()
  WsClient(const WsClient&) = delete;
  WsClient& operator=(const WsClient&) = delete;

  void connect();
  void send(const Bytes& data);  // one BINARY frame; dropped unless open
  [[nodiscard]] bool isOpen() const noexcept;
  // Where the connect's time went, for the app's log: the last attempt's DNS lookup, TCP connect,
  // TLS handshake and WebSocket upgrade (-1: not reached), and how many attempts there were.
  struct ConnectTimes {
    int dnsMs = -1, tcpMs = -1, tlsMs = -1, upgradeMs = -1;
    int attempts = 0;  // more than 1: a stalled attempt was begun again (WsOptions::connectAttemptMs)
  };
  [[nodiscard]] ConnectTimes connectTimes() const;
  // Sends a close frame (1000), waits briefly for the server's, and joins
  // the I/O thread.
  void close();

  std::function<void()> onOpen;
  std::function<void(Bytes)> onBytes;
  std::function<void(uint16_t code, std::string reason)> onClose;

 private:
  void run();
  void loop(net::Stream& s, Bytes rx);
  void wake();
  net::Io flushLocked(net::Stream& s);  // writes out_ as far as possible

  std::string url_;
  WsOptions opts_;
  std::thread thread_;
  // The wake pair (net/sockets.h): a pipe on POSIX, a loopback TCP pair on Windows.
  int wakeRead_ = -1, wakeWrite_ = -1;
  std::atomic<bool> open_{false};
  std::atomic<bool> stop_{false};
  // Guards the stream (a TLS session is not thread-safe) and the output
  // buffer: the I/O thread reads/writes under it, send() writes under it.
  mutable std::mutex timesMtx_;
  ConnectTimes times_;  // under timesMtx_
  std::mutex ioMtx_;
  net::Stream* stream_ = nullptr;  // set while the connection is open
  std::string out_;                // encoded frames not yet written
  size_t outOff_ = 0;              // written prefix of out_
  bool closeSent_ = false;
  uint16_t closeCode_ = 1006;  // set by loop(): what onClose reports
  std::string closeReason_;
};

}  // namespace wa::socket
