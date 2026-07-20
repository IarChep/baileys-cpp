#pragma once
#include "common.h"

namespace wa::crypto {
Bytes randomBytes(size_t n);
Bytes sha256(const Bytes& data);
Bytes md5(const Bytes& data);
Bytes hmacSha256(const Bytes& key, const Bytes& data);
Bytes hkdf(const Bytes& ikm, size_t length, const Bytes& salt, const Bytes& info);
// AES-256-GCM; 16-byte tag appended to ciphertext (matches Baileys aesEncryptGCM)
Bytes aesGcmEncrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv, const Bytes& aad);
Bytes aesGcmDecrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv, const Bytes& aad);
}  // namespace wa::crypto
