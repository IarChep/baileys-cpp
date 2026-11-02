#pragma once
#include <initializer_list>
#include <span>

#include "common.h"
#include "wa_error.h"

// Symmetric primitives over mbedTLS. Decrypting data that came from elsewhere can fail
// (authentication, padding, length): those are errors 400 ("crypto"). Anything else
// failing (mbedTLS itself, a key or IV of the wrong size from our own code) throws.
namespace wa::crypto {
[[nodiscard]] Bytes randomBytes(size_t n);  // CSPRNG (mbedTLS CTR-DRBG, thread-safe)
[[nodiscard]] Bytes sha256(const Bytes& data);
[[nodiscard]] Bytes sha512(const Bytes& data);
[[nodiscard]] Bytes md5(const Bytes& data);
[[nodiscard]] Bytes hmacSha256(const Bytes& key, const Bytes& data);
[[nodiscard]] Bytes hmacSha512(const Bytes& key, const Bytes& data);
// HMAC-SHA1 over the concatenation of `parts` (VoIP: WARP tags, STUN MESSAGE-INTEGRITY).
[[nodiscard]] Bytes hmacSha1(std::span<const uint8_t> key, std::initializer_list<std::span<const uint8_t>> parts);
[[nodiscard]] Bytes hkdf(const Bytes& ikm, size_t length, const Bytes& salt, const Bytes& info);
// AES-256-GCM; 16-byte tag appended to ciphertext (matches Baileys aesEncryptGCM)
[[nodiscard]] Bytes aesGcmEncrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv, const Bytes& aad);
[[nodiscard]] Result<Bytes> aesGcmDecrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv, const Bytes& aad);
// AES-256-CBC with PKCS#7 padding (Node's 'aes-256-cbc' default; Signal messages)
[[nodiscard]] Bytes aesCbcEncrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv);
[[nodiscard]] Result<Bytes> aesCbcDecrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv);
// AES-CTR with a 128-bit big-endian counter (encrypt == decrypt): AES-256 for a
// 32-byte key (Baileys aesEncryptCTR / aesDecryptCTR), AES-128 for a 16-byte one (SRTP)
[[nodiscard]] Bytes aesCtr(const Bytes& data, const Bytes& key, const Bytes& iv);
// PBKDF2-HMAC-SHA256
[[nodiscard]] Bytes pbkdf2Sha256(const Bytes& password, const Bytes& salt, uint32_t iterations, size_t length);
// Constant-time equality (MAC checks).
[[nodiscard]] bool constantTimeEqual(const Bytes& a, const Bytes& b);

// HMAC-SHA256 with the key absorbed once: every further MAC under the same
// key (HKDF expand blocks, Signal chain keys) costs two compressions less.
class HmacSha256 {
 public:
  explicit HmacSha256(std::span<const uint8_t> key);
  ~HmacSha256();  // wipes the key state
  HmacSha256(const HmacSha256&) = delete;
  HmacSha256& operator=(const HmacSha256&) = delete;
  [[nodiscard]] Bytes mac(std::span<const uint8_t> data) const { return mac({data}); }
  // over the concatenation of `parts`
  [[nodiscard]] Bytes mac(std::initializer_list<std::span<const uint8_t>> parts) const;

 private:
  // mbedtls_sha256_context after the ipad / opad block (not exposed here)
  alignas(16) unsigned char inner_[128];
  alignas(16) unsigned char outer_[128];
};

// ---- streaming (media files) ----

// AES-256-CBC in pieces. With `padding` PKCS#7 is added/checked on finish();
// without it every update must stay block-aligned overall.
class AesCbcStream {
 public:
  AesCbcStream(const Bytes& key, const Bytes& iv, bool encrypt, bool padding = true);
  ~AesCbcStream();
  AesCbcStream(const AesCbcStream&) = delete;
  AesCbcStream& operator=(const AesCbcStream&) = delete;
  [[nodiscard]] Bytes update(std::span<const uint8_t> input);
  [[nodiscard]] Result<Bytes> finish();  // bad padding: error 400

 private:
  void* ctx_;  // mbedtls_cipher_context_t
};

// SHA-256 / HMAC-SHA256 over pieces.
class Sha256Stream {
 public:
  explicit Sha256Stream(const Bytes* hmacKey = nullptr);  // HMAC when a key is given
  ~Sha256Stream();
  Sha256Stream(const Sha256Stream&) = delete;
  Sha256Stream& operator=(const Sha256Stream&) = delete;
  void update(std::span<const uint8_t> data);
  Bytes digest();

 private:
  void* ctx_;  // mbedtls_md_context_t
  bool hmac_;
};
}  // namespace wa::crypto
