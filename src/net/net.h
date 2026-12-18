#pragma once
#include <chrono>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

// Networking under the WebSocket and HTTP clients: TCP, proxies (Baileys'
// `agent` / `fetchAgent`) and TLS (mbedTLS). POSIX sockets; every socket is
// non-blocking and waits go through poll() with a deadline.
namespace wa::net {

struct NetError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;
[[nodiscard]] inline Deadline deadlineIn(int ms) { return Clock::now() + std::chrono::milliseconds(ms); }

// scheme://[user[:password]@]host[:port][/path?query]
struct Url {
  std::string scheme;          // lower-case
  std::string host;            // without IPv6 brackets
  uint16_t port = 0;           // the scheme's default when absent
  std::string target;          // path + query, "/" when empty
  std::string user, password;  // percent-decoded
};
// Throws NetError for anything it cannot parse.
[[nodiscard]] Url parseUrl(const std::string& url);
// "host" or "host:port" (the port only when it is not the scheme default);
// IPv6 hosts get brackets. For Host headers.
[[nodiscard]] std::string hostHeader(const Url& url);

enum class Io { Ok, WantRead, WantWrite, Eof };
struct IoResult {
  size_t n = 0;
  Io status = Io::Ok;
};

// A byte stream: TCP, or TLS over another stream. read/write never block;
// they report WantRead / WantWrite instead (then poll fd()). After a write
// reported WantRead/WantWrite, the next write must start at the same data
// offset (it may pass more bytes); reads may happen in between. Errors throw
// NetError.
class Stream {
 public:
  virtual ~Stream() = default;
  [[nodiscard]] virtual IoResult read(std::span<uint8_t> buf) = 0;
  [[nodiscard]] virtual IoResult write(std::span<const uint8_t> data) = 0;
  // Bytes already read from the socket but not handed out yet (TLS records);
  // poll() cannot see them.
  [[nodiscard]] virtual bool hasPending() const noexcept { return false; }
  [[nodiscard]] virtual int fd() const noexcept = 0;
};

// Waits until fd is readable (or writable). false on timeout; throws
// NetError("cancelled") when the thread's CancelScope fd becomes readable.
[[nodiscard]] bool waitFd(int fd, bool forWrite, Deadline deadline);

// While alive, every wait on this thread also watches `fd` (e.g. the read end
// of a pipe): once it is readable, waits throw NetError("cancelled"). Lets
// another thread abort a connect/handshake in progress.
class CancelScope {
 public:
  explicit CancelScope(int fd) noexcept;
  ~CancelScope();
  CancelScope(const CancelScope&) = delete;
  CancelScope& operator=(const CancelScope&) = delete;

 private:
  int prev_;
};

// Blocking helpers over a Stream. readSome returns 0 at end of stream; both
// throw NetError on timeout.
[[nodiscard]] size_t readSome(Stream& s, std::span<uint8_t> buf, Deadline deadline);
void writeAll(Stream& s, std::span<const uint8_t> data, Deadline deadline);
inline void writeAll(Stream& s, std::string_view data, Deadline deadline) {
  writeAll(s, {reinterpret_cast<const uint8_t*>(data.data()), data.size()}, deadline);
}

// CA bundle for TLS peer verification: `configured` when non-empty (a PEM
// file path, PEM text, or "NONE" to disable verification), otherwise the
// first system bundle found. Throws when there is none: mbedTLS cannot read
// the OS trust store.
[[nodiscard]] std::string resolveTlsCaFile(const std::string& configured);
// mbedTLS's process-wide setup before any (D)TLS session: PSA crypto, and the
// cipher-suite list it otherwise builds lazily without a lock. Throws NetError.
void initPsaOnce();

struct ConnectOptions {
  // Proxy URL, empty for a direct connection:
  //   http://[user:pass@]host:port    HTTP CONNECT tunnel
  //   https://[user:pass@]host:port   the same over TLS to the proxy
  //   socks5://  socks5h://            SOCKS5 (h: the proxy resolves names)
  //   socks4://  socks4a://            SOCKS4 (a: the proxy resolves names)
  // user/password: Basic auth for HTTP proxies, RFC 1929 for SOCKS5,
  // the user id for SOCKS4.
  std::string proxy;
  // CA bundle for TLS (see resolveTlsCaFile), used for the target and for an
  // https:// proxy. Empty = system bundle.
  std::string tlsCaFile;
  // Filled when set, for the app's log: the DNS lookup, the TCP connect and the TLS handshake of
  // this call (-1: not reached). On a slow link they tell which of the three is the long one.
  struct Times {
    int dnsMs = -1, tcpMs = -1, tlsMs = -1;
  };
  Times* times = nullptr;
};

// The address a host answered on last time, as text ("" none). A DNS lookup on a mobile link
// sometimes stalls for 4-5 s, so tcpConnect tries this address first - without asking DNS - and
// resolves only when it does not answer. Kept for the process; an app that wants it across starts
// saves addressHint() after a connect and hands it back with setAddressHint() before the next one.
[[nodiscard]] std::string addressHint(const std::string& host);
void setAddressHint(const std::string& host, const std::string& ip);

// Opens a stream to host:port, through opts.proxy when set, with TLS on top
// when `tls` (SNI + certificate and host name verification). Throws NetError.
[[nodiscard]] std::unique_ptr<Stream> connect(const std::string& host, uint16_t port, bool tls,
                                              const ConnectOptions& opts, Deadline deadline);

// Wraps `inner` in a TLS client session for `host` (handshake done before
// returning).
[[nodiscard]] std::unique_ptr<Stream> startTls(std::unique_ptr<Stream> inner, const std::string& host,
                                               const std::string& caFile, Deadline deadline);

}  // namespace wa::net
