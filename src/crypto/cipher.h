#pragma once
#include "common.h"

// Symmetric primitives over mbedTLS. Every function throws std::runtime_error
// on failure (including authentication/padding failures on decrypt).
namespace wa::crypto {
Bytes randomBytes(size_t n);  // CSPRNG (mbedTLS CTR-DRBG, thread-safe)
Bytes sha256(const Bytes& data);
Bytes sha512(const Bytes& data);
Bytes md5(const Bytes& data);
Bytes hmacSha256(const Bytes& key, const Bytes& data);
Bytes hmacSha512(const Bytes& key, const Bytes& data);
Bytes hkdf(const Bytes& ikm, size_t length, const Bytes& salt, const Bytes& info);
// AES-256-GCM; 16-byte tag appended to ciphertext (matches Baileys aesEncryptGCM)
Bytes aesGcmEncrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv, const Bytes& aad);
Bytes aesGcmDecrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv, const Bytes& aad);
// AES-256-CBC with PKCS#7 padding (Node's 'aes-256-cbc' default; Signal messages)
Bytes aesCbcEncrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv);
Bytes aesCbcDecrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv);
// AES-256-CTR (encrypt == decrypt; Baileys aesEncryptCTR / aesDecryptCTR)
Bytes aesCtr(const Bytes& data, const Bytes& key, const Bytes& iv);
// PBKDF2-HMAC-SHA256
Bytes pbkdf2Sha256(const Bytes& password, const Bytes& salt, uint32_t iterations, size_t length);
// Constant-time equality (MAC checks).
bool constantTimeEqual(const Bytes& a, const Bytes& b);

// ---- streaming (media files) ----

// AES-256-CBC in pieces. With `padding` PKCS#7 is added/checked on finish();
// without it every update must stay block-aligned overall.
class AesCbcStream {
 public:
  AesCbcStream(const Bytes& key, const Bytes& iv, bool encrypt, bool padding = true);
  ~AesCbcStream();
  AesCbcStream(const AesCbcStream&) = delete;
  AesCbcStream& operator=(const AesCbcStream&) = delete;
  Bytes update(const uint8_t* data, size_t len);
  Bytes finish();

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
  void update(const uint8_t* data, size_t len);
  void update(const Bytes& b) { update(b.data(), b.size()); }
  Bytes digest();

 private:
  void* ctx_;  // mbedtls_md_context_t
  bool hmac_;
};
}  // namespace wa::crypto
