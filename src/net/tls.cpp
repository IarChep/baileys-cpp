// TLS client sessions (mbedTLS) over any net::Stream: a TCP socket, or
// another TLS stream when an https:// proxy tunnels to a TLS target.
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>

#include "crypto/cipher.h"
#include "net/net.h"
#include "net/sockets.h"

namespace wa::net {

namespace {

std::string mbedError(int rc) {
  char buf[160];
  mbedtls_strerror(rc, buf, sizeof buf);
  return std::string(buf) + " (-0x" + [&] {
    char hex[16];
    std::snprintf(hex, sizeof hex, "%04x", static_cast<unsigned>(-rc));
    return std::string(hex);
  }() + ")";
}

int randomCallback(void*, unsigned char* out, size_t len) {
  const Bytes b = crypto::randomBytes(len);
  std::memcpy(out, b.data(), len);
  return 0;
}

// The CA bundle, parsed once and shared by every TLS connection: a bundle of ~140 certificates
// takes a phone's CPU hundreds of ms to parse, and the WebSocket and each download parsed it
// again. Read-only once parsed, so connections verify against it at the same time (mbedTLS only
// reads a CA chain). One entry per PEM text or file; a file is parsed again once its size or
// time changes, and the old chain lives on in the connections still using it.
struct CaChain {
  CaChain() { mbedtls_x509_crt_init(&crt); }
  ~CaChain() { mbedtls_x509_crt_free(&crt); }
  CaChain(const CaChain&) = delete;
  CaChain& operator=(const CaChain&) = delete;
  mbedtls_x509_crt crt;
};

std::shared_ptr<const CaChain> loadCaChain(const std::string& caFile) {
  struct Entry {
    std::string stamp;  // a file's size and time; "" for PEM text
    std::shared_ptr<const CaChain> chain;
  };
  static std::mutex mtx;
  static std::map<std::string, Entry> cache;  // PEM text or file path -> the parsed bundle
  const bool pem = caFile.rfind("-----BEGIN", 0) == 0;
  std::string stamp;
  if (!pem) {
    std::error_code ec, ec2;
    const auto time = std::filesystem::last_write_time(caFile, ec);
    const auto size = std::filesystem::file_size(caFile, ec2);
    if (!ec && !ec2) stamp = std::to_string(size) + "|" + std::to_string(static_cast<long long>(time.time_since_epoch().count()));
  }
  std::lock_guard<std::mutex> lk(mtx);
  if (auto it = cache.find(caFile); it != cache.end() && it->second.stamp == stamp) return it->second.chain;
  auto chain = std::make_shared<CaChain>();
  int rc;
  if (pem)  // PEM text; the length includes the NUL
    rc = mbedtls_x509_crt_parse(&chain->crt, reinterpret_cast<const unsigned char*>(caFile.c_str()), caFile.size() + 1);
  else rc = mbedtls_x509_crt_parse_file(&chain->crt, caFile.c_str());
  // > 0: some certificates of a system bundle did not parse; fine while at least one did.
  if (rc < 0 || chain->crt.version == 0) throw NetError("cannot load TLS CA bundle " + caFile + ": " + mbedError(rc));
  cache[caFile] = Entry{stamp, chain};
  return chain;
}

class TlsStream final : public Stream {
 public:
  TlsStream(std::unique_ptr<Stream> inner, const std::string& host, const std::string& caFile, Deadline deadline)
      : inner_(std::move(inner)) {
    initPsaOnce();
    mbedtls_ssl_init(&ssl_);
    mbedtls_ssl_config_init(&conf_);
    try {
      setup(host, caFile);
      handshake(host, deadline);
      if (verifyIp_) verifyIpHost(host);
    } catch (...) {
      release();
      throw;
    }
  }

  TlsStream(const TlsStream&) = delete;
  TlsStream& operator=(const TlsStream&) = delete;

  ~TlsStream() override {
    mbedtls_ssl_close_notify(&ssl_);  // best effort, non-blocking
    release();
  }

  IoResult read(std::span<uint8_t> buf) override {
    for (;;) {
      const int rc = mbedtls_ssl_read(&ssl_, buf.data(), buf.size());
      if (rc > 0) return {static_cast<size_t>(rc), Io::Ok};
      if (rc == 0 || rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || rc == MBEDTLS_ERR_SSL_CONN_EOF) return {0, Io::Eof};
      if (rc == MBEDTLS_ERR_SSL_WANT_READ) return {0, Io::WantRead};
      if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) return {0, Io::WantWrite};
      // TLS 1.3 tickets and the like surface here; just read on.
      if (rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) continue;
      throw NetError("TLS read failed: " + mbedError(rc));
    }
  }

  // When mbedtls_ssl_write returns WANT_*, the record is already encrypted in
  // its output buffer and the same write (same length) must be repeated to
  // flush it. That rule stays in here: after WantWrite the caller retries at
  // the same offset with any length, and may read in between (in stream TLS
  // mbedtls_ssl_read only writes to send an alert, which flushes the pending
  // record first; that case is detected through out_left). After the
  // handshake, WANT_* from a write always means "record buffered".
  IoResult write(std::span<const uint8_t> data) override {
    const uint8_t* buf = data.data();
    size_t len = data.size();
    if (pendingLen_) {
      if (ssl_.MBEDTLS_PRIVATE(out_left) == 0) {  // flushed by a read meanwhile
        const size_t n = pendingLen_;
        pendingLen_ = 0;
        return {n, Io::Ok};
      }
      len = pendingLen_;  // `buf` is not read again: the record is buffered
    } else {
      const int maxLen = mbedtls_ssl_get_max_out_record_payload(&ssl_);
      if (maxLen > 0) len = std::min(len, static_cast<size_t>(maxLen));
    }
    const int rc = mbedtls_ssl_write(&ssl_, buf, len);
    if (rc >= 0) {
      pendingLen_ = 0;
      return {static_cast<size_t>(rc), Io::Ok};
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
      pendingLen_ = len;
      return {0, rc == MBEDTLS_ERR_SSL_WANT_READ ? Io::WantRead : Io::WantWrite};
    }
    throw NetError("TLS write failed: " + mbedError(rc));
  }

  bool hasPending() const noexcept override { return mbedtls_ssl_get_bytes_avail(&ssl_) > 0 || inner_->hasPending(); }
  int fd() const noexcept override { return inner_->fd(); }

 private:
  void setup(const std::string& host, const std::string& caFile) {
    int rc = mbedtls_ssl_config_defaults(&conf_, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc) throw NetError("TLS config failed: " + mbedError(rc));
    mbedtls_ssl_conf_rng(&conf_, randomCallback, nullptr);
    if (caFile == "NONE") {
      mbedtls_ssl_conf_authmode(&conf_, MBEDTLS_SSL_VERIFY_NONE);
    } else {
      ca_ = loadCaChain(caFile);
      mbedtls_ssl_conf_ca_chain(&conf_, const_cast<mbedtls_x509_crt*>(&ca_->crt), nullptr);
      // An IP address may not go into SNI (RFC 6066 3), and mbedTLS matches
      // names only through the SNI host name: for IPs the chain is checked
      // in the handshake and the address after it (verifyIpHost).
      verifyIp_ = isIpLiteral(host);
      mbedtls_ssl_conf_authmode(&conf_, verifyIp_ ? MBEDTLS_SSL_VERIFY_OPTIONAL : MBEDTLS_SSL_VERIFY_REQUIRED);
    }
    rc = mbedtls_ssl_setup(&ssl_, &conf_);
    if (rc) throw NetError("TLS setup failed: " + mbedError(rc));
    // SNI + certificate name check; none for IP addresses
    rc = mbedtls_ssl_set_hostname(&ssl_, isIpLiteral(host) ? nullptr : host.c_str());
    if (rc) throw NetError("TLS host name failed: " + mbedError(rc));
    mbedtls_ssl_set_bio(&ssl_, inner_.get(), sendCallback, recvCallback, nullptr);
  }

  static bool isIpLiteral(const std::string& host) { return sock::parseIp(host).has_value(); }

  // The peer's chain against our CAs with the IP address as the expected
  // name (mbedTLS matches it against iPAddress subjectAltNames).
  void verifyIpHost(const std::string& host) {
    const mbedtls_x509_crt* peer = mbedtls_ssl_get_peer_cert(&ssl_);
    uint32_t flags = 0;
    const int rc =
        peer ? mbedtls_x509_crt_verify(const_cast<mbedtls_x509_crt*>(peer), const_cast<mbedtls_x509_crt*>(&ca_->crt),
                                       nullptr, host.c_str(), &flags, nullptr, nullptr)
             : -1;
    if (rc == 0) return;
    char info[512] = "no peer certificate";
    if (flags) mbedtls_x509_crt_verify_info(info, sizeof info, "", flags);
    std::string why = info;
    while (!why.empty() && (why.back() == '\n' || why.back() == ' ')) why.pop_back();
    throw NetError("TLS handshake with " + host + " failed: certificate verification failed [" + why + "]");
  }

  void handshake(const std::string& host, Deadline deadline) {
    for (;;) {
      const int rc = mbedtls_ssl_handshake(&ssl_);
      if (rc == 0) return;
      if (rc == MBEDTLS_ERR_SSL_WANT_READ) {
        if (!inner_->hasPending() && !waitFd(fd(), false, deadline)) throw NetTimeout("TLS handshake timed out");
      } else if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
        if (!waitFd(fd(), true, deadline)) throw NetTimeout("TLS handshake timed out");
      } else if (rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
        continue;
      } else {
        std::string msg = "TLS handshake with " + host + " failed: " + mbedError(rc);
        if (const uint32_t flags = mbedtls_ssl_get_verify_result(&ssl_); flags && flags != uint32_t(-1)) {
          char info[512];
          mbedtls_x509_crt_verify_info(info, sizeof info, "", flags);
          std::string why = info;
          while (!why.empty() && (why.back() == '\n' || why.back() == ' ')) why.pop_back();
          msg += " [" + why + "]";
        }
        throw NetError(msg);
      }
    }
  }

  static int sendCallback(void* ctx, const unsigned char* buf, size_t len) {
    try {
      const IoResult r = static_cast<Stream*>(ctx)->write({buf, len});
      switch (r.status) {
        case Io::Ok: return static_cast<int>(r.n);
        case Io::WantWrite: return MBEDTLS_ERR_SSL_WANT_WRITE;
        case Io::WantRead: return MBEDTLS_ERR_SSL_WANT_READ;
        case Io::Eof: return MBEDTLS_ERR_NET_CONN_RESET;
      }
    } catch (...) {  // nothing may unwind through mbedTLS (C)
    }
    return MBEDTLS_ERR_NET_SEND_FAILED;
  }

  static int recvCallback(void* ctx, unsigned char* buf, size_t len) {
    try {
      const IoResult r = static_cast<Stream*>(ctx)->read({buf, len});
      switch (r.status) {
        case Io::Ok: return static_cast<int>(r.n);
        case Io::WantRead: return MBEDTLS_ERR_SSL_WANT_READ;
        case Io::WantWrite: return MBEDTLS_ERR_SSL_WANT_WRITE;
        case Io::Eof: return 0;
      }
    } catch (...) {  // nothing may unwind through mbedTLS (C)
    }
    return MBEDTLS_ERR_NET_RECV_FAILED;
  }

  void release() {
    mbedtls_ssl_free(&ssl_);
    mbedtls_ssl_config_free(&conf_);
  }

  std::unique_ptr<Stream> inner_;
  mbedtls_ssl_context ssl_;
  mbedtls_ssl_config conf_;
  std::shared_ptr<const CaChain> ca_;  // null when verification is off
  size_t pendingLen_ = 0;  // length of a buffered record still being flushed
  bool verifyIp_ = false;  // IP host: name checked after the handshake
};

}  // namespace

void initPsaOnce() {
  // TLS 1.3 in mbedTLS 3.6 runs on the PSA crypto API. The cipher-suite list
  // is built lazily on first use without a lock: build it here, once.
  static std::once_flag once;
  static psa_status_t status = PSA_SUCCESS;
  std::call_once(once, [] {
    status = psa_crypto_init();
    mbedtls_ssl_list_ciphersuites();
  });
  if (status != PSA_SUCCESS) throw NetError("psa_crypto_init failed: " + std::to_string(status));
}

std::unique_ptr<Stream> startTls(std::unique_ptr<Stream> inner, const std::string& host, const std::string& caFile,
                                 Deadline deadline) {
  return std::make_unique<TlsStream>(std::move(inner), host, caFile, deadline);
}

}  // namespace wa::net
