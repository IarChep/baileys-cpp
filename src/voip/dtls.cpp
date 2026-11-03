#include "voip/dtls.h"

#include <mbedtls/ecp.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include <algorithm>
#include <cstring>

#include "crypto/cipher.h"
#include "net/net.h"

namespace wa::voip {

namespace sock = net::sock;
using Clock = std::chrono::steady_clock;

namespace {

int randomCallback(void*, unsigned char* out, size_t len) {
  const Bytes b = crypto::randomBytes(len);
  std::memcpy(out, b.data(), len);
  return 0;
}

bool samePeer(const sock::Address& a, const sock::Address& b) {
  return a.family == b.family && a.port == b.port &&
         std::memcmp(a.ip, b.ip, a.family == sock::Family::V6 ? 16 : 4) == 0;
}

}  // namespace

struct DtlsSession::State {
  sock::Fd fd;
  sock::Address peer;
  mbedtls_ssl_context ssl;
  mbedtls_ssl_config conf;
  mbedtls_x509_crt cert;
  mbedtls_pk_context key;
  // mbedtls_ssl_set_timer_cb's timer: an intermediate and a final deadline.
  Clock::time_point intermediate, final;
  bool timerArmed = false;
  bool ok = false;  // set up; false: every call fails

  State(sock::Fd f, const sock::Address& p, DtlsRole role) : fd(f), peer(p) {
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&cert);
    mbedtls_pk_init(&key);
    try {
      orThrow(net::initPsaOnce());  // also builds mbedTLS's cipher-suite list, which races when lazy
    } catch (const std::exception&) {
      return;
    }
    ok = makeCertificate() && configure(role);
  }
  ~State() {
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&cert);
    mbedtls_pk_free(&key);
  }
  State(const State&) = delete;
  State& operator=(const State&) = delete;

  // A fresh ECDSA P-256 key and a self-signed certificate for it ("CN=wa-voip", as whatsapp-rust).
  bool makeCertificate() {
    if (mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) != 0 ||
        mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key), randomCallback, nullptr) != 0)
      return false;
    mbedtls_x509write_cert w;
    mbedtls_x509write_crt_init(&w);
    const Bytes serial = crypto::randomBytes(16);
    uint8_t serialPositive[16];
    std::memcpy(serialPositive, serial.data(), 16);
    serialPositive[0] &= 0x7f;
    mbedtls_x509write_crt_set_version(&w, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&w, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&w, &key);
    mbedtls_x509write_crt_set_issuer_key(&w, &key);
    uint8_t der[1024];
    int n = -1;
    if (mbedtls_x509write_crt_set_subject_name(&w, "CN=wa-voip") == 0 &&
        mbedtls_x509write_crt_set_issuer_name(&w, "CN=wa-voip") == 0 &&
        mbedtls_x509write_crt_set_serial_raw(&w, serialPositive, sizeof serialPositive) == 0 &&
        mbedtls_x509write_crt_set_validity(&w, "20240101000000", "20491231235959") == 0)
      n = mbedtls_x509write_crt_der(&w, der, sizeof der, randomCallback, nullptr);
    mbedtls_x509write_crt_free(&w);
    // The DER is written at the end of the buffer.
    return n > 0 && mbedtls_x509_crt_parse_der(&cert, der + sizeof der - n, static_cast<size_t>(n)) == 0;
  }

  bool configure(DtlsRole role) {
    const int endpoint = role == DtlsRole::Client ? MBEDTLS_SSL_IS_CLIENT : MBEDTLS_SSL_IS_SERVER;
    if (mbedtls_ssl_config_defaults(&conf, endpoint, MBEDTLS_SSL_TRANSPORT_DATAGRAM, MBEDTLS_SSL_PRESET_DEFAULT) != 0)
      return false;
    mbedtls_ssl_conf_rng(&conf, randomCallback, nullptr);
    // The client never checks the relay's certificate; the test server asks for
    // ours (as a WebRTC peer does) without checking it either.
    mbedtls_ssl_conf_authmode(&conf, role == DtlsRole::Client ? MBEDTLS_SSL_VERIFY_NONE : MBEDTLS_SSL_VERIFY_OPTIONAL);
    if (role == DtlsRole::Server) mbedtls_ssl_conf_dtls_cookies(&conf, nullptr, nullptr, nullptr);
    if (mbedtls_ssl_conf_own_cert(&conf, &cert, &key) != 0 || mbedtls_ssl_setup(&ssl, &conf) != 0) return false;
    mbedtls_ssl_set_bio(&ssl, this, send, recv, nullptr);
    mbedtls_ssl_set_timer_cb(&ssl, this, setDelay, getDelay);
    return true;
  }

  static int send(void* ctx, const unsigned char* buf, size_t len) {
    auto* s = static_cast<State*>(ctx);
    const long n = sock::sendTo(s->fd, buf, len, s->peer);
    if (n >= 0) return static_cast<int>(n);
    return sock::wouldBlock(sock::lastError()) || sock::interrupted(sock::lastError()) ? MBEDTLS_ERR_SSL_WANT_WRITE
                                                                                       : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
  }

  static int recv(void* ctx, unsigned char* buf, size_t len) {
    auto* s = static_cast<State*>(ctx);
    for (;;) {
      sock::Address from;
      const long n = sock::recvFrom(s->fd, buf, len, &from);
      if (n >= 0) {
        if (samePeer(from, s->peer)) return static_cast<int>(n);
        continue;  // not our peer's
      }
      const int err = sock::lastError();
      if (sock::interrupted(err)) continue;
      // Anything else on a UDP socket (ICMP unreachable, an oversized datagram)
      // is one lost datagram, which DTLS retransmits through.
      return MBEDTLS_ERR_SSL_WANT_READ;
    }
  }

  static void setDelay(void* ctx, uint32_t intMs, uint32_t finMs) {
    auto* s = static_cast<State*>(ctx);
    s->timerArmed = finMs != 0;
    const auto now = Clock::now();
    s->intermediate = now + std::chrono::milliseconds(intMs);
    s->final = now + std::chrono::milliseconds(finMs);
  }

  static int getDelay(void* ctx) {
    auto* s = static_cast<State*>(ctx);
    if (!s->timerArmed) return -1;
    const auto now = Clock::now();
    return now >= s->final ? 2 : now >= s->intermediate ? 1 : 0;
  }
};

DtlsSession::DtlsSession(sock::Fd udp, const sock::Address& peer, DtlsRole role)
    : s_(std::make_unique<State>(udp, peer, role)) {}

DtlsSession::~DtlsSession() {
  if (s_->ok && mbedtls_ssl_is_handshake_over(&s_->ssl)) (void)mbedtls_ssl_close_notify(&s_->ssl);
}

bool DtlsSession::handshake(std::chrono::milliseconds timeout, const std::stop_token& stop) {
  if (!s_->ok) return false;
  const auto deadline = Clock::now() + timeout;
  for (;;) {
    const int rc = mbedtls_ssl_handshake(&s_->ssl);
    if (rc == 0) return true;
    if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) return false;
    const auto now = Clock::now();
    if (now >= deadline || stop.stop_requested()) return false;
    // Wake for a datagram, the retransmission timer, the deadline or a stop check.
    auto until = s_->timerArmed ? std::min(deadline, s_->final) : deadline;
    if (stop.stop_possible()) until = std::min(until, now + std::chrono::milliseconds(50));
    const auto waitMs = std::chrono::ceil<std::chrono::milliseconds>(std::max(until - now, Clock::duration::zero()));
    sock::PollFd p{s_->fd, sock::kReadable, 0};
    (void)sock::poll(&p, 1, static_cast<int>(waitMs.count()));
  }
}

long DtlsSession::write(std::span<const uint8_t> data) {
  if (!s_->ok) return -1;
  const int rc = mbedtls_ssl_write(&s_->ssl, data.data(), data.size());
  if (rc >= 0) return rc;
  return rc == MBEDTLS_ERR_SSL_WANT_WRITE || rc == MBEDTLS_ERR_SSL_WANT_READ ? 0 : -1;
}

long DtlsSession::read(std::span<uint8_t> out) {
  if (!s_->ok) return -1;
  const int rc = mbedtls_ssl_read(&s_->ssl, out.data(), out.size());
  if (rc >= 0) return rc;
  // A record that fails to authenticate is dropped inside mbedTLS; what gets
  // here is the end of the session, or nothing to read.
  return rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE || rc == MBEDTLS_ERR_SSL_TIMEOUT ? 0 : -1;
}

bool DtlsSession::pending() const noexcept { return s_->ok && mbedtls_ssl_check_pending(&s_->ssl) != 0; }

}  // namespace wa::voip
