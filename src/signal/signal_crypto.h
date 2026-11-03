#pragma once
#include <string_view>
#include <vector>

#include "common.h"
#include "wa_error.h"

// Port of libsignal-node src/crypto.js + src/curve.js (the implementation
// Baileys uses). Public keys here are Signal's 33-byte `0x05 || key` form,
// exactly as libsignal-node passes them around; 32-byte keys are accepted too.
namespace wa::signal {

struct KeyPair {
  Bytes pubKey;   // 33 bytes, 0x05-prefixed
  Bytes privKey;  // 32 bytes
};

// curve.js
[[nodiscard]] KeyPair generateKeyPair();
// An error 400 for a malformed or low-order peer key.
[[nodiscard]] Result<Bytes> calculateAgreement(const Bytes& pubKey, const Bytes& privKey);
[[nodiscard]] Bytes calculateSignature(const Bytes& privKey, const Bytes& message);
// false for a bad or malformed (not 64-byte) signature.
[[nodiscard]] bool verifySignature(const Bytes& pubKey, const Bytes& message, const Bytes& signature);

// crypto.js
[[nodiscard]] Bytes encrypt(const Bytes& key, const Bytes& data, const Bytes& iv);  // AES-256-CBC
[[nodiscard]] Result<Bytes> decrypt(const Bytes& key, const Bytes& data, const Bytes& iv);
[[nodiscard]] Bytes calculateMAC(const Bytes& key, const Bytes& data);  // HMAC-SHA256
[[nodiscard]] Bytes hash(const Bytes& data);                            // SHA-512
// HKDF-SHA256 returning `chunks` (1..3) 32-byte blocks; salt must be 32 bytes.
[[nodiscard]] std::vector<Bytes> deriveSecrets(const Bytes& input, const Bytes& salt, const Bytes& info,
                                               int chunks = 3);
// An error "Bad MAC" ("signal") unless mac == HMAC(key, data)[0..length).
[[nodiscard]] Result<void> verifyMAC(const Bytes& data, const Bytes& key, const Bytes& mac, size_t length);

[[nodiscard]] Bytes toBytes(std::string_view s);

}  // namespace wa::signal
