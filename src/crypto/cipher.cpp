#include "crypto/cipher.h"

#include <mbedtls/cipher.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/gcm.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>

#include <cstdio>
#include <mutex>
#include <stdexcept>
#include <string>

namespace wa::crypto {
namespace {
constexpr size_t kGcmTagLen = 16;

[[noreturn]] void fail(const std::string& what, int rc = 0) {
  if (rc == 0) throw std::runtime_error(what);
  char code[16];
  std::snprintf(code, sizeof(code), "%04x", static_cast<unsigned>(-rc));
  throw std::runtime_error(what + " (mbedtls -0x" + code + ")");
}

// One process-wide DRBG seeded from the OS entropy source. mbedTLS contexts
// are not thread-safe by themselves (MBEDTLS_THREADING_C is off by default),
// so every call is serialized.
class Rng {
 public:
  Rng() {
    mbedtls_entropy_init(&entropy_);
    mbedtls_ctr_drbg_init(&drbg_);
    static const char pers[] = "baileys-cpp";
    int rc = mbedtls_ctr_drbg_seed(&drbg_, mbedtls_entropy_func, &entropy_,
                                   reinterpret_cast<const unsigned char*>(pers), sizeof(pers) - 1);
    if (rc != 0) fail("CTR-DRBG seed failed", rc);
  }
  ~Rng() {
    mbedtls_ctr_drbg_free(&drbg_);
    mbedtls_entropy_free(&entropy_);
  }
  Rng(const Rng&) = delete;
  Rng& operator=(const Rng&) = delete;
  void fill(uint8_t* out, size_t n) {
    std::lock_guard<std::mutex> lk(mtx_);
    while (n > 0) {
      size_t chunk = n < MBEDTLS_CTR_DRBG_MAX_REQUEST ? n : MBEDTLS_CTR_DRBG_MAX_REQUEST;
      int rc = mbedtls_ctr_drbg_random(&drbg_, out, chunk);
      if (rc != 0) fail("CTR-DRBG random failed", rc);
      out += chunk;
      n -= chunk;
    }
  }

 private:
  std::mutex mtx_;
  mbedtls_entropy_context entropy_;
  mbedtls_ctr_drbg_context drbg_;
};

Rng& rng() {
  static Rng r;
  return r;
}

const mbedtls_md_info_t* md(mbedtls_md_type_t t) {
  const mbedtls_md_info_t* info = mbedtls_md_info_from_type(t);
  if (!info) fail("digest not available in this mbedTLS build");
  return info;
}

Bytes digest(mbedtls_md_type_t t, const Bytes& data) {
  const mbedtls_md_info_t* info = md(t);
  Bytes out(mbedtls_md_get_size(info));
  int rc = mbedtls_md(info, data.data(), data.size(), out.data());
  if (rc != 0) fail("digest failed", rc);
  return out;
}

void checkKey(const Bytes& key) {
  if (key.size() != 32) fail("AES-256 key must be 32 bytes");
}

// AES-256-CBC through the generic cipher layer (it implements PKCS#7).
Bytes aesCbc(const Bytes& in, const Bytes& key, const Bytes& iv, mbedtls_operation_t op) {
  checkKey(key);
  if (iv.size() != 16) fail("AES-CBC IV must be 16 bytes");
  mbedtls_cipher_context_t ctx;
  mbedtls_cipher_init(&ctx);
  Bytes out(in.size() + 16);
  size_t olen = 0;
  int rc = mbedtls_cipher_setup(&ctx, mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_CBC));
  if (rc == 0) rc = mbedtls_cipher_setkey(&ctx, key.data(), 256, op);
  if (rc == 0) rc = mbedtls_cipher_set_padding_mode(&ctx, MBEDTLS_PADDING_PKCS7);
  if (rc == 0)
    rc = mbedtls_cipher_crypt(&ctx, iv.data(), iv.size(), in.data(), in.size(), out.data(), &olen);
  mbedtls_cipher_free(&ctx);
  if (rc != 0) fail(op == MBEDTLS_ENCRYPT ? "AES-CBC encrypt failed" : "AES-CBC decrypt failed", rc);
  out.resize(olen);
  return out;
}

}  // namespace

Bytes randomBytes(size_t n) {
  Bytes out(n);
  if (n) rng().fill(out.data(), n);
  return out;
}

Bytes sha256(const Bytes& data) { return digest(MBEDTLS_MD_SHA256, data); }
Bytes sha512(const Bytes& data) { return digest(MBEDTLS_MD_SHA512, data); }
Bytes md5(const Bytes& data) { return digest(MBEDTLS_MD_MD5, data); }

Bytes hmacSha256(const Bytes& key, const Bytes& data) {
  Bytes out(32);
  int rc = mbedtls_md_hmac(md(MBEDTLS_MD_SHA256), key.data(), key.size(), data.data(),
                           data.size(), out.data());
  if (rc != 0) fail("HMAC-SHA256 failed", rc);
  return out;
}

Bytes hmacSha512(const Bytes& key, const Bytes& data) {
  Bytes out(64);
  int rc = mbedtls_md_hmac(md(MBEDTLS_MD_SHA512), key.data(), key.size(), data.data(), data.size(), out.data());
  if (rc != 0) fail("HMAC-SHA512 failed", rc);
  return out;
}

Bytes hkdf(const Bytes& ikm, size_t length, const Bytes& salt, const Bytes& info) {
  // RFC 5869 allows an empty IKM (Baileys' finishInit uses one); mbedTLS accepts it.
  Bytes out(length);
  int rc = mbedtls_hkdf(md(MBEDTLS_MD_SHA256), salt.data(), salt.size(), ikm.data(), ikm.size(),
                        info.data(), info.size(), out.data(), out.size());
  if (rc != 0) fail("HKDF failed", rc);
  return out;
}

Bytes aesGcmEncrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv, const Bytes& aad) {
  checkKey(key);
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  Bytes out(plaintext.size() + kGcmTagLen);
  int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key.data(), 256);
  if (rc == 0)
    rc = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, plaintext.size(), iv.data(),
                                   iv.size(), aad.data(), aad.size(), plaintext.data(), out.data(),
                                   kGcmTagLen, out.data() + plaintext.size());
  mbedtls_gcm_free(&ctx);
  if (rc != 0) fail("AES-GCM encrypt failed", rc);
  return out;
}

Bytes aesGcmDecrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv, const Bytes& aad) {
  checkKey(key);
  if (ciphertext.size() < kGcmTagLen) fail("ciphertext too short for GCM tag");
  const size_t ctLen = ciphertext.size() - kGcmTagLen;
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  Bytes out(ctLen);
  int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key.data(), 256);
  if (rc == 0)
    rc = mbedtls_gcm_auth_decrypt(&ctx, ctLen, iv.data(), iv.size(), aad.data(), aad.size(),
                                  ciphertext.data() + ctLen, kGcmTagLen, ciphertext.data(),
                                  out.data());
  mbedtls_gcm_free(&ctx);
  if (rc == MBEDTLS_ERR_GCM_AUTH_FAILED) fail("AES-GCM decrypt: authentication tag mismatch");
  if (rc != 0) fail("AES-GCM decrypt failed", rc);
  return out;
}

Bytes aesCtr(const Bytes& data, const Bytes& key, const Bytes& iv) {
  checkKey(key);
  if (iv.size() != 16) fail("AES-CTR IV must be 16 bytes");
  mbedtls_cipher_context_t ctx;
  mbedtls_cipher_init(&ctx);
  Bytes out(data.size() + 16);
  size_t olen = 0;
  int rc = mbedtls_cipher_setup(&ctx, mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_CTR));
  if (rc == 0) rc = mbedtls_cipher_setkey(&ctx, key.data(), 256, MBEDTLS_ENCRYPT);
  if (rc == 0) rc = mbedtls_cipher_crypt(&ctx, iv.data(), iv.size(), data.data(), data.size(), out.data(), &olen);
  mbedtls_cipher_free(&ctx);
  if (rc != 0) fail("AES-CTR failed", rc);
  out.resize(olen);
  return out;
}

Bytes pbkdf2Sha256(const Bytes& password, const Bytes& salt, uint32_t iterations, size_t length) {
  Bytes out(length);
  int rc = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, password.data(), password.size(), salt.data(), salt.size(),
                                         iterations, static_cast<uint32_t>(length), out.data());
  if (rc != 0) fail("PBKDF2 failed", rc);
  return out;
}

Bytes aesCbcEncrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv) {
  return aesCbc(plaintext, key, iv, MBEDTLS_ENCRYPT);
}

Bytes aesCbcDecrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv) {
  return aesCbc(ciphertext, key, iv, MBEDTLS_DECRYPT);
}

AesCbcStream::AesCbcStream(const Bytes& key, const Bytes& iv, bool encrypt, bool padding) {
  checkKey(key);
  if (iv.size() != 16) fail("AES-CBC IV must be 16 bytes");
  auto* ctx = new mbedtls_cipher_context_t;
  mbedtls_cipher_init(ctx);
  ctx_ = ctx;
  int rc = mbedtls_cipher_setup(ctx, mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_CBC));
  if (rc == 0) rc = mbedtls_cipher_setkey(ctx, key.data(), 256, encrypt ? MBEDTLS_ENCRYPT : MBEDTLS_DECRYPT);
  if (rc == 0) rc = mbedtls_cipher_set_padding_mode(ctx, padding ? MBEDTLS_PADDING_PKCS7 : MBEDTLS_PADDING_NONE);
  if (rc == 0) rc = mbedtls_cipher_set_iv(ctx, iv.data(), iv.size());
  if (rc == 0) rc = mbedtls_cipher_reset(ctx);
  if (rc != 0) {
    mbedtls_cipher_free(ctx);
    delete ctx;
    fail("AES-CBC setup failed", rc);
  }
}

AesCbcStream::~AesCbcStream() {
  auto* ctx = static_cast<mbedtls_cipher_context_t*>(ctx_);
  mbedtls_cipher_free(ctx);
  delete ctx;
}

Bytes AesCbcStream::update(std::span<const uint8_t> input) {
  const uint8_t* data = input.data();
  const size_t len = input.size();
  auto* ctx = static_cast<mbedtls_cipher_context_t*>(ctx_);
  Bytes out(len + 16);
  size_t olen = 0;
  if (len && mbedtls_cipher_update(ctx, data, len, out.data(), &olen) != 0) fail("AES-CBC update failed");
  out.resize(olen);
  return out;
}

Bytes AesCbcStream::finish() {
  auto* ctx = static_cast<mbedtls_cipher_context_t*>(ctx_);
  Bytes out(16);
  size_t olen = 0;
  const int rc = mbedtls_cipher_finish(ctx, out.data(), &olen);
  if (rc != 0) fail("AES-CBC finish failed (bad padding?)", rc);
  out.resize(olen);
  return out;
}

Sha256Stream::Sha256Stream(const Bytes* hmacKey) : hmac_(hmacKey != nullptr) {
  auto* ctx = new mbedtls_md_context_t;
  mbedtls_md_init(ctx);
  ctx_ = ctx;
  int rc = mbedtls_md_setup(ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), hmac_ ? 1 : 0);
  if (rc == 0) rc = hmac_ ? mbedtls_md_hmac_starts(ctx, hmacKey->data(), hmacKey->size()) : mbedtls_md_starts(ctx);
  if (rc != 0) {
    mbedtls_md_free(ctx);
    delete ctx;
    fail("SHA-256 setup failed", rc);
  }
}

Sha256Stream::~Sha256Stream() {
  auto* ctx = static_cast<mbedtls_md_context_t*>(ctx_);
  mbedtls_md_free(ctx);
  delete ctx;
}

void Sha256Stream::update(std::span<const uint8_t> data) {
  auto* ctx = static_cast<mbedtls_md_context_t*>(ctx_);
  if (data.empty()) return;
  const int rc = hmac_ ? mbedtls_md_hmac_update(ctx, data.data(), data.size())
                       : mbedtls_md_update(ctx, data.data(), data.size());
  if (rc != 0) fail("SHA-256 update failed", rc);
}

Bytes Sha256Stream::digest() {
  auto* ctx = static_cast<mbedtls_md_context_t*>(ctx_);
  Bytes out(32);
  const int rc = hmac_ ? mbedtls_md_hmac_finish(ctx, out.data()) : mbedtls_md_finish(ctx, out.data());
  if (rc != 0) fail("SHA-256 finish failed", rc);
  return out;
}

bool constantTimeEqual(const Bytes& a, const Bytes& b) {
  if (a.size() != b.size()) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < a.size(); ++i) diff |= a[i] ^ b[i];
  return diff == 0;
}

}  // namespace wa::crypto
