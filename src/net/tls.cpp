// TLS client sessions (mbedTLS) over any net::Stream: a TCP socket, or
// another TLS stream when an https:// proxy tunnels to a TLS target.
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include <algorithm>
#include <cstring>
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

class TlsStream final : public Stream {
 public:
  explicit TlsStream(std::unique_ptr<Stream> inner) : inner_(std::move(inner)) {
    mbedtls_ssl_init(&ssl_);
    mbedtls_ssl_config_init(&conf_);
    mbedtls_x509_crt_init(&ca_);
  }

  TlsStream(const TlsStream&) = delete;
  TlsStream& operator=(const TlsStream&) = delete;

  ~TlsStream() override {
    if (open_) mbedtls_ssl_close_notify(&ssl_);  // best effort, non-blocking
    mbedtls_ssl_free(&ssl_);
    mbedtls_ssl_config_free(&conf_);
    mbedtls_x509_crt_free(&ca_);
  }

  // Configuration, handshake and (for an IP host) the address check.
  Result<void> open(const std::string& host, const std::string& caFile, Deadline deadline) {
    WA_TRY_VOID(initPsaOnce());
    WA_TRY_VOID(setup(host, caFile));
    WA_TRY_VOID(handshake(host, deadline));
    if (verifyIp_) WA_TRY_VOID(verifyIpHost(host));
    open_ = true;
    return {};
  }

  Result<IoResult> read(std::span<uint8_t> buf) override {
    for (;;) {
      const int rc = mbedtls_ssl_read(&ssl_, buf.data(), buf.size());
      if (rc > 0) return IoResult{static_cast<size_t>(rc), Io::Ok};
      if (rc == 0 || rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || rc == MBEDTLS_ERR_SSL_CONN_EOF)
        return IoResult{0, Io::Eof};
      if (rc == MBEDTLS_ERR_SSL_WANT_READ) return IoResult{0, Io::WantRead};
      if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) return IoResult{0, Io::WantWrite};
      // TLS 1.3 tickets and the like surface here; just read on.
      if (rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) continue;
      return netError("TLS read failed: " + mbedError(rc));
    }
  }

  // When mbedtls_ssl_write returns WANT_*, the record is already encrypted in
  // its output buffer and the same write (same length) must be repeated to
  // flush it. That rule stays in here: after WantWrite the caller retries at
  // the same offset with any length, and may read in between (in stream TLS
  // mbedtls_ssl_read only writes to send an alert, which flushes the pending
  // record first; that case is detected through out_left). After the
  // handshake, WANT_* from a write always means "record buffered".
  Result<IoResult> write(std::span<const uint8_t> data) override {
    const uint8_t* buf = data.data();
    size_t len = data.size();
    if (pendingLen_) {
      if (ssl_.MBEDTLS_PRIVATE(out_left) == 0) {  // flushed by a read meanwhile
        const size_t n = pendingLen_;
        pendingLen_ = 0;
        return IoResult{n, Io::Ok};
      }
      len = pendingLen_;  // `buf` is not read again: the record is buffered
    } else {
      const int maxLen = mbedtls_ssl_get_max_out_record_payload(&ssl_);
      if (maxLen > 0) len = std::min(len, static_cast<size_t>(maxLen));
    }
    const int rc = mbedtls_ssl_write(&ssl_, buf, len);
    if (rc >= 0) {
      pendingLen_ = 0;
      return IoResult{static_cast<size_t>(rc), Io::Ok};
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
      pendingLen_ = len;
      return IoResult{0, rc == MBEDTLS_ERR_SSL_WANT_READ ? Io::WantRead : Io::WantWrite};
    }
    return netError("TLS write failed: " + mbedError(rc));
  }

  bool hasPending() const noexcept override { return mbedtls_ssl_get_bytes_avail(&ssl_) > 0 || inner_->hasPending(); }
  int fd() const noexcept override { return inner_->fd(); }

 private:
  Result<void> setup(const std::string& host, const std::string& caFile) {
    int rc = mbedtls_ssl_config_defaults(&conf_, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc) return netError("TLS config failed: " + mbedError(rc));
    mbedtls_ssl_conf_rng(&conf_, randomCallback, nullptr);
    if (caFile == "NONE") {
      mbedtls_ssl_conf_authmode(&conf_, MBEDTLS_SSL_VERIFY_NONE);
    } else {
      if (caFile.rfind("-----BEGIN", 0) == 0)  // PEM text; the length includes the NUL
        rc = mbedtls_x509_crt_parse(&ca_, reinterpret_cast<const unsigned char*>(caFile.c_str()), caFile.size() + 1);
      else rc = mbedtls_x509_crt_parse_file(&ca_, caFile.c_str());
      // > 0: some certificates of a system bundle did not parse; fine while
      // at least one did.
      if (rc < 0 || ca_.version == 0)
        return netError("cannot load TLS CA bundle " + caFile + ": " + mbedError(rc), kNetBadInput);
      mbedtls_ssl_conf_ca_chain(&conf_, &ca_, nullptr);
      // An IP address may not go into SNI (RFC 6066 3), and mbedTLS matches
      // names only through the SNI host name: for IPs the chain is checked
      // in the handshake and the address after it (verifyIpHost).
      verifyIp_ = isIpLiteral(host);
      mbedtls_ssl_conf_authmode(&conf_, verifyIp_ ? MBEDTLS_SSL_VERIFY_OPTIONAL : MBEDTLS_SSL_VERIFY_REQUIRED);
    }
    rc = mbedtls_ssl_setup(&ssl_, &conf_);
    if (rc) return netError("TLS setup failed: " + mbedError(rc));
    // SNI + certificate name check; none for IP addresses
    rc = mbedtls_ssl_set_hostname(&ssl_, isIpLiteral(host) ? nullptr : host.c_str());
    if (rc) return netError("TLS host name failed: " + mbedError(rc));
    mbedtls_ssl_set_bio(&ssl_, inner_.get(), sendCallback, recvCallback, nullptr);
    return {};
  }

  static bool isIpLiteral(const std::string& host) { return sock::parseIp(host).has_value(); }

  // The peer's chain against our CAs with the IP address as the expected
  // name (mbedTLS matches it against iPAddress subjectAltNames).
  Result<void> verifyIpHost(const std::string& host) {
    const mbedtls_x509_crt* peer = mbedtls_ssl_get_peer_cert(&ssl_);
    uint32_t flags = 0;
    const int rc = peer ? mbedtls_x509_crt_verify(const_cast<mbedtls_x509_crt*>(peer), &ca_, nullptr, host.c_str(),
                                                  &flags, nullptr, nullptr)
                        : -1;
    if (rc == 0) return {};
    char info[512] = "no peer certificate";
    if (flags) mbedtls_x509_crt_verify_info(info, sizeof info, "", flags);
    std::string why = info;
    while (!why.empty() && (why.back() == '\n' || why.back() == ' ')) why.pop_back();
    return netError("TLS handshake with " + host + " failed: certificate verification failed [" + why + "]");
  }

  Result<void> handshake(const std::string& host, Deadline deadline) {
    for (;;) {
      const int rc = mbedtls_ssl_handshake(&ssl_);
      if (rc == 0) return {};
      if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
        const bool forWrite = rc == MBEDTLS_ERR_SSL_WANT_WRITE;
        if (forWrite || !inner_->hasPending()) {
          WA_TRY(ready, waitFd(fd(), forWrite, deadline));
          if (!ready) return netError("TLS handshake timed out", kNetTimeout);
        }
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
        return netError(msg);
      }
    }
  }

  static int sendCallback(void* ctx, const unsigned char* buf, size_t len) {
    try {  // nothing may unwind through mbedTLS (C)
      const auto io = static_cast<Stream*>(ctx)->write({buf, len});
      if (!io) return MBEDTLS_ERR_NET_SEND_FAILED;
      const IoResult& r = *io;
      switch (r.status) {
        case Io::Ok: return static_cast<int>(r.n);
        case Io::WantWrite: return MBEDTLS_ERR_SSL_WANT_WRITE;
        case Io::WantRead: return MBEDTLS_ERR_SSL_WANT_READ;
        case Io::Eof: return MBEDTLS_ERR_NET_CONN_RESET;
      }
    } catch (...) {
    }
    return MBEDTLS_ERR_NET_SEND_FAILED;
  }

  static int recvCallback(void* ctx, unsigned char* buf, size_t len) {
    try {  // nothing may unwind through mbedTLS (C)
      const auto io = static_cast<Stream*>(ctx)->read({buf, len});
      if (!io) return MBEDTLS_ERR_NET_RECV_FAILED;
      const IoResult& r = *io;
      switch (r.status) {
        case Io::Ok: return static_cast<int>(r.n);
        case Io::WantRead: return MBEDTLS_ERR_SSL_WANT_READ;
        case Io::WantWrite: return MBEDTLS_ERR_SSL_WANT_WRITE;
        case Io::Eof: return 0;
      }
    } catch (...) {
    }
    return MBEDTLS_ERR_NET_RECV_FAILED;
  }

  std::unique_ptr<Stream> inner_;
  mbedtls_ssl_context ssl_;
  mbedtls_ssl_config conf_;
  mbedtls_x509_crt ca_;
  size_t pendingLen_ = 0;  // length of a buffered record still being flushed
  bool verifyIp_ = false;  // IP host: name checked after the handshake
  bool open_ = false;      // handshake done
};

}  // namespace

Result<void> initPsaOnce() {
  // TLS 1.3 in mbedTLS 3.6 runs on the PSA crypto API. The cipher-suite list
  // is built lazily on first use without a lock: build it here, once.
  static std::once_flag once;
  static psa_status_t status = PSA_SUCCESS;
  std::call_once(once, [] {
    status = psa_crypto_init();
    mbedtls_ssl_list_ciphersuites();
  });
  if (status != PSA_SUCCESS) return netError("psa_crypto_init failed: " + std::to_string(status));
  return {};
}

Result<std::unique_ptr<Stream>> startTls(std::unique_ptr<Stream> inner, const std::string& host,
                                         const std::string& caFile, Deadline deadline) {
  auto tls = std::make_unique<TlsStream>(std::move(inner));
  WA_TRY_VOID(tls->open(host, caFile, deadline));
  return std::unique_ptr<Stream>(std::move(tls));
}

}  // namespace wa::net
