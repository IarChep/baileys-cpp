#include "crypto/cipher.h"

#include <mbedtls/cipher.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha256.h>
#include <mbedtls/sha512.h>

#include <algorithm>
#include <cstdio>
#include <mutex>
#include <new>
#include <stdexcept>
#include <string>

namespace wa::crypto {
namespace {
constexpr size_t kGcmTagLen = 16;

// An empty vector's data() is nullptr, and mbedTLS memcpy()s even empty
// buffers: memcpy(dst, NULL, 0) is undefined behaviour (UBSan reports it).
// Every buffer that may be empty reaches mbedTLS through these.
const uint8_t* inPtr(std::span<const uint8_t> b) noexcept {
  static constexpr uint8_t kNone = 0;
  return b.empty() ? &kNone : b.data();
}
uint8_t* outPtr(std::span<uint8_t> b) noexcept {
  static uint8_t none;  // never written: its length is 0
  return b.empty() ? &none : b.data();
}

[[noreturn]] void mbedFail(const std::string& what, int rc = 0) {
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
    if (rc != 0) mbedFail("CTR-DRBG seed failed", rc);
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
      if (rc != 0) mbedFail("CTR-DRBG random failed", rc);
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
  if (!info) mbedFail("digest not available in this mbedTLS build");
  return info;
}

Bytes digest(mbedtls_md_type_t t, const Bytes& data) {
  const mbedtls_md_info_t* info = md(t);
  Bytes out(mbedtls_md_get_size(info));
  int rc = mbedtls_md(info, inPtr(data), data.size(), out.data());
  if (rc != 0) mbedFail("digest failed", rc);
  return out;
}

void checkKey(const Bytes& key) {
  if (key.size() != 32) mbedFail("AES-256 key must be 32 bytes");
}

// AES-256-CBC through the generic cipher layer (it implements PKCS#7); the mbedTLS
// result, `out` on success.
int aesCbc(const Bytes& in, const Bytes& key, const Bytes& iv, mbedtls_operation_t op, Bytes& out) {
  checkKey(key);
  if (iv.size() != 16) mbedFail("AES-CBC IV must be 16 bytes");
  mbedtls_cipher_context_t ctx;
  mbedtls_cipher_init(&ctx);
  out.assign(in.size() + 16, 0);
  size_t olen = 0;
  int rc = mbedtls_cipher_setup(&ctx, mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_CBC));
  if (rc == 0) rc = mbedtls_cipher_setkey(&ctx, key.data(), 256, op);
  if (rc == 0) rc = mbedtls_cipher_set_padding_mode(&ctx, MBEDTLS_PADDING_PKCS7);
  if (rc == 0) rc = mbedtls_cipher_crypt(&ctx, iv.data(), iv.size(), inPtr(in), in.size(), out.data(), &olen);
  mbedtls_cipher_free(&ctx);
  out.resize(rc == 0 ? olen : 0);
  return rc;
}

}  // namespace

Bytes randomBytes(size_t n) {
  Bytes out(n);
  if (n) rng().fill(out.data(), n);
  return out;
}

Bytes sha256(const Bytes& data) {
  Bytes out(32);
  if (int rc = mbedtls_sha256(inPtr(data), data.size(), out.data(), 0); rc != 0) mbedFail("SHA-256 failed", rc);
  return out;
}
Bytes sha512(const Bytes& data) {
  Bytes out(64);
  if (int rc = mbedtls_sha512(inPtr(data), data.size(), out.data(), 0); rc != 0) mbedFail("SHA-512 failed", rc);
  return out;
}
Bytes md5(const Bytes& data) { return digest(MBEDTLS_MD_MD5, data); }

// ------------------------------------------------------------- HMAC-SHA256

static_assert(sizeof(mbedtls_sha256_context) <= 128 && alignof(mbedtls_sha256_context) <= 16);

namespace {
mbedtls_sha256_context* sha(unsigned char* storage) {
  return std::launder(reinterpret_cast<mbedtls_sha256_context*>(storage));
}
const mbedtls_sha256_context* sha(const unsigned char* storage) {
  return std::launder(reinterpret_cast<const mbedtls_sha256_context*>(storage));
}
void startWithPad(mbedtls_sha256_context* c, const uint8_t k[64], uint8_t x) {
  uint8_t pad[64];
  for (int i = 0; i < 64; ++i) pad[i] = k[i] ^ x;
  mbedtls_sha256_init(c);
  int rc = mbedtls_sha256_starts(c, 0);
  if (rc == 0) rc = mbedtls_sha256_update(c, pad, sizeof pad);
  mbedtls_platform_zeroize(pad, sizeof pad);
  if (rc != 0) mbedFail("HMAC-SHA256 setup failed", rc);
}
}  // namespace

HmacSha256::HmacSha256(std::span<const uint8_t> key) {
  uint8_t k[64] = {};  // RFC 2104: longer keys are hashed, shorter ones zero-padded
  if (key.size() > sizeof k) {
    if (int rc = mbedtls_sha256(key.data(), key.size(), k, 0); rc != 0) mbedFail("HMAC-SHA256 key hash failed", rc);
  } else {
    std::copy(key.begin(), key.end(), k);
  }
  startWithPad(new (inner_) mbedtls_sha256_context, k, 0x36);
  startWithPad(new (outer_) mbedtls_sha256_context, k, 0x5c);
  mbedtls_platform_zeroize(k, sizeof k);
}

HmacSha256::~HmacSha256() {
  mbedtls_sha256_free(sha(inner_));  // zeroizes
  mbedtls_sha256_free(sha(outer_));
}

Bytes HmacSha256::mac(std::initializer_list<std::span<const uint8_t>> parts) const {
  mbedtls_sha256_context c;
  mbedtls_sha256_init(&c);
  mbedtls_sha256_clone(&c, sha(inner_));
  int rc = 0;
  for (const auto& p : parts)
    if (rc == 0 && !p.empty()) rc = mbedtls_sha256_update(&c, p.data(), p.size());
  uint8_t innerHash[32];
  if (rc == 0) rc = mbedtls_sha256_finish(&c, innerHash);
  Bytes out(32);
  if (rc == 0) {
    mbedtls_sha256_clone(&c, sha(outer_));
    rc = mbedtls_sha256_update(&c, innerHash, sizeof innerHash);
  }
  if (rc == 0) rc = mbedtls_sha256_finish(&c, out.data());
  mbedtls_sha256_free(&c);
  mbedtls_platform_zeroize(innerHash, sizeof innerHash);
  if (rc != 0) mbedFail("HMAC-SHA256 failed", rc);
  return out;
}

Bytes hmacSha256(const Bytes& key, const Bytes& data) { return HmacSha256(key).mac(data); }

Bytes hmacSha1(std::span<const uint8_t> key, std::initializer_list<std::span<const uint8_t>> parts) {
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  Bytes out(20);
  int rc = mbedtls_md_setup(&ctx, md(MBEDTLS_MD_SHA1), 1);
  if (rc == 0) rc = mbedtls_md_hmac_starts(&ctx, inPtr(key), key.size());
  for (const auto& p : parts)
    if (rc == 0 && !p.empty()) rc = mbedtls_md_hmac_update(&ctx, p.data(), p.size());
  if (rc == 0) rc = mbedtls_md_hmac_finish(&ctx, out.data());
  mbedtls_md_free(&ctx);
  if (rc != 0) mbedFail("HMAC-SHA1 failed", rc);
  return out;
}

Bytes hmacSha512(const Bytes& key, const Bytes& data) {
  Bytes out(64);
  int rc = mbedtls_md_hmac(md(MBEDTLS_MD_SHA512), inPtr(key), key.size(), inPtr(data), data.size(), out.data());
  if (rc != 0) mbedFail("HMAC-SHA512 failed", rc);
  return out;
}

// RFC 5869 (an empty IKM is allowed: Baileys' finishInit uses one). An empty
// salt is HashLen zeros, which HMAC pads to the same key block anyway.
Bytes hkdf(const Bytes& ikm, size_t length, const Bytes& salt, const Bytes& info) {
  if (length > 255 * 32) mbedFail("HKDF output too long");
  const HmacSha256 prk(HmacSha256(salt).mac(ikm));
  Bytes out;
  out.reserve(length);
  Bytes t;
  for (uint8_t i = 1; out.size() < length; ++i) {
    const uint8_t counter[1] = {i};
    t = prk.mac({t, info, counter});
    out.insert(out.end(), t.begin(), t.begin() + static_cast<std::ptrdiff_t>(std::min(t.size(), length - out.size())));
  }
  return out;
}

Bytes aesGcmEncrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv, const Bytes& aad) {
  checkKey(key);
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  Bytes out(plaintext.size() + kGcmTagLen);
  int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key.data(), 256);
  if (rc == 0)
    rc = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, plaintext.size(), iv.data(), iv.size(), inPtr(aad),
                                   aad.size(), inPtr(plaintext), out.data(), kGcmTagLen, out.data() + plaintext.size());
  mbedtls_gcm_free(&ctx);
  if (rc != 0) mbedFail("AES-GCM encrypt failed", rc);
  return out;
}

Result<Bytes> aesGcmDecrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv, const Bytes& aad) {
  checkKey(key);
  if (ciphertext.size() < kGcmTagLen) return wa::fail("ciphertext too short for GCM tag", 400, "crypto");
  const size_t ctLen = ciphertext.size() - kGcmTagLen;
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  Bytes out(ctLen);
  int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key.data(), 256);
  if (rc == 0)
    rc = mbedtls_gcm_auth_decrypt(&ctx, ctLen, iv.data(), iv.size(), inPtr(aad), aad.size(), ciphertext.data() + ctLen,
                                  kGcmTagLen, ciphertext.data(), outPtr(out));
  mbedtls_gcm_free(&ctx);
  if (rc == MBEDTLS_ERR_GCM_AUTH_FAILED) return wa::fail("AES-GCM decrypt: authentication tag mismatch", 400, "crypto");
  if (rc != 0) mbedFail("AES-GCM decrypt failed", rc);
  return out;
}

Bytes aesCtr(const Bytes& data, const Bytes& key, const Bytes& iv) {
  if (key.size() != 16 && key.size() != 32) mbedFail("AES-CTR key must be 16 or 32 bytes");
  if (iv.size() != 16) mbedFail("AES-CTR IV must be 16 bytes");
  mbedtls_cipher_context_t ctx;
  mbedtls_cipher_init(&ctx);
  Bytes out(data.size() + 16);
  size_t olen = 0;
  const bool aes128 = key.size() == 16;
  int rc = mbedtls_cipher_setup(
      &ctx, mbedtls_cipher_info_from_type(aes128 ? MBEDTLS_CIPHER_AES_128_CTR : MBEDTLS_CIPHER_AES_256_CTR));
  if (rc == 0) rc = mbedtls_cipher_setkey(&ctx, key.data(), aes128 ? 128 : 256, MBEDTLS_ENCRYPT);
  if (rc == 0) rc = mbedtls_cipher_crypt(&ctx, iv.data(), iv.size(), inPtr(data), data.size(), out.data(), &olen);
  mbedtls_cipher_free(&ctx);
  if (rc != 0) mbedFail("AES-CTR failed", rc);
  out.resize(olen);
  return out;
}

Bytes pbkdf2Sha256(const Bytes& password, const Bytes& salt, uint32_t iterations, size_t length) {
  Bytes out(length);
  int rc = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, inPtr(password), password.size(), inPtr(salt), salt.size(),
                                         iterations, static_cast<uint32_t>(length), outPtr(out));
  if (rc != 0) mbedFail("PBKDF2 failed", rc);
  return out;
}

Bytes aesCbcEncrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv) {
  Bytes out;
  if (int rc = aesCbc(plaintext, key, iv, MBEDTLS_ENCRYPT, out)) mbedFail("AES-CBC encrypt failed", rc);
  return out;
}

Result<Bytes> aesCbcDecrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv) {
  Bytes out;
  if (aesCbc(ciphertext, key, iv, MBEDTLS_DECRYPT, out) != 0) return wa::fail("AES-CBC decrypt failed (bad padding?)", 400, "crypto");
  return out;
}

AesCbcStream::AesCbcStream(const Bytes& key, const Bytes& iv, bool encrypt, bool padding) {
  checkKey(key);
  if (iv.size() != 16) mbedFail("AES-CBC IV must be 16 bytes");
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
    mbedFail("AES-CBC setup failed", rc);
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
  if (len && mbedtls_cipher_update(ctx, data, len, out.data(), &olen) != 0) mbedFail("AES-CBC update failed");
  out.resize(olen);
  return out;
}

Result<Bytes> AesCbcStream::finish() {
  auto* ctx = static_cast<mbedtls_cipher_context_t*>(ctx_);
  Bytes out(16);
  size_t olen = 0;
  if (mbedtls_cipher_finish(ctx, out.data(), &olen) != 0) return wa::fail("AES-CBC finish failed (bad padding?)", 400, "crypto");
  out.resize(olen);
  return out;
}

Sha256Stream::Sha256Stream(const Bytes* hmacKey) : hmac_(hmacKey != nullptr) {
  auto* ctx = new mbedtls_md_context_t;
  mbedtls_md_init(ctx);
  ctx_ = ctx;
  int rc = mbedtls_md_setup(ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), hmac_ ? 1 : 0);
  if (rc == 0) rc = hmac_ ? mbedtls_md_hmac_starts(ctx, inPtr(*hmacKey), hmacKey->size()) : mbedtls_md_starts(ctx);
  if (rc != 0) {
    mbedtls_md_free(ctx);
    delete ctx;
    mbedFail("SHA-256 setup failed", rc);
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
  const int rc =
      hmac_ ? mbedtls_md_hmac_update(ctx, data.data(), data.size()) : mbedtls_md_update(ctx, data.data(), data.size());
  if (rc != 0) mbedFail("SHA-256 update failed", rc);
}

Bytes Sha256Stream::digest() {
  auto* ctx = static_cast<mbedtls_md_context_t*>(ctx_);
  Bytes out(32);
  const int rc = hmac_ ? mbedtls_md_hmac_finish(ctx, out.data()) : mbedtls_md_finish(ctx, out.data());
  if (rc != 0) mbedFail("SHA-256 finish failed", rc);
  return out;
}

bool constantTimeEqual(const Bytes& a, const Bytes& b) {
  if (a.size() != b.size()) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < a.size(); ++i) diff |= a[i] ^ b[i];
  return diff == 0;
}

}  // namespace wa::crypto
