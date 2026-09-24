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
Bytes hkdf(const Bytes& ikm, size_t length, const Bytes& salt, const Bytes& info);
// AES-256-GCM; 16-byte tag appended to ciphertext (matches Baileys aesEncryptGCM)
Bytes aesGcmEncrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv, const Bytes& aad);
Bytes aesGcmDecrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv, const Bytes& aad);
// AES-256-CBC with PKCS#7 padding (Node's 'aes-256-cbc' default; Signal messages)
Bytes aesCbcEncrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv);
Bytes aesCbcDecrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv);
// Constant-time equality (MAC checks).
bool constantTimeEqual(const Bytes& a, const Bytes& b);
}  // namespace wa::crypto
