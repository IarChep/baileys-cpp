#pragma once
#include <chrono>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "utils/cache_store.h"

// Networking under the WebSocket and HTTP clients: TCP, proxies (Baileys'
// `agent` / `fetchAgent`) and TLS (mbedTLS). POSIX sockets; every socket is
// non-blocking and waits go through poll() with a deadline.
namespace wa::net {

struct NetError : std::runtime_error {
  using std::runtime_error::runtime_error;
};
// A wait that ran into its deadline (connect, TLS handshake, read, write), as opposed to a refusal
// or a broken connection: the caller may begin again on a fresh connection.
struct NetTimeout : NetError {
  using NetError::NetError;
};

namespace sock {
struct Address;
}

// Which IP versions connect() may use: every address the library dials or picks itself - the
// host, a proxy, the target behind a SOCKS proxy that is resolved here (socks5://, socks4://).
// Where the proxy resolves the name (socks5h://, socks4a://, http(s)://) it picks the address.
// A host that resolves to no address of the version, or is a literal of the other one, fails
// with NetError.
enum class IpFamily : uint8_t {
  Any,  // both, raced (connectFirst)
  V4,   // IPv4 only
  V6,   // IPv6 only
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
  // host -> the address it answered on last time (see AddressCache). Unset = defaultAddressCache().
  std::shared_ptr<utils::CacheStore<std::string>> addressCache;
  IpFamily ipFamily = IpFamily::Any;
};

// host -> the address that answered on it last time, as an IP literal. connect() dials that address
// first, without a DNS lookup - one on a mobile link now and then stalls for seconds - and resolves
// only when it does not answer within 4 s; whichever address answers is stored back. Entries are
// only ever read through sock::parseIp, so a stale or bad one costs a lookup, never a wrong host
// (TLS still checks the name).
using AddressCache = utils::CacheStore<std::string>;
// The process-wide one, entries kept 6 h: shared by every socket and HTTP request, so that a new
// socket after a reconnect finds the address the old one used. Apps that want it across starts
// pass their own CacheStore.
[[nodiscard]] std::shared_ptr<AddressCache> defaultAddressCache();

// Where a connect()'s time went, for the app's log; -1: the step was not reached. dnsMs is 0 when
// the remembered address answered without a lookup.
struct ConnectTimes {
  int dnsMs = -1, tcpMs = -1, tlsMs = -1;
};

// Opens a stream to host:port, through opts.proxy when set, with TLS on top
// when `tls` (SNI + certificate and host name verification). Throws NetError
// (NetTimeout when the deadline passed). `times`, when set, is filled as the
// steps go, also when one of them fails.
[[nodiscard]] std::unique_ptr<Stream> connect(const std::string& host, uint16_t port, bool tls,
                                              const ConnectOptions& opts, Deadline deadline,
                                              ConnectTimes* times = nullptr);

// connect()'s TCP step over addresses already resolved, Happy Eyeballs style (RFC 8305): the
// families interleaved, the first one's first; the next address dialled once the previous ones
// have had 250 ms without an answer (or at once when one fails), up to 4 at a time; the first to
// connect wins and the rest are closed. A dead route (IPv6 on many mobile networks) so costs
// 250 ms, not the deadline. `winner`: the index in `addrs` that connected. Throws NetError
// (NetTimeout when the deadline passed with attempts still pending).
[[nodiscard]] std::unique_ptr<Stream> connectFirst(const std::vector<sock::Address>& addrs, Deadline deadline,
                                                   size_t* winner = nullptr);

// Wraps `inner` in a TLS client session for `host` (handshake done before
// returning).
[[nodiscard]] std::unique_ptr<Stream> startTls(std::unique_ptr<Stream> inner, const std::string& host,
                                               const std::string& caFile, Deadline deadline);

}  // namespace wa::net
