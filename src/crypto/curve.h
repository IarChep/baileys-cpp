#pragma once
#include "common.h"

// Curve25519 as used by Signal / WhatsApp (libsignal-node `curve`):
// X25519 key agreement and XEdDSA signatures over Montgomery keys.
//
// Public keys are accepted either raw (32 bytes) or in Signal's 33-byte
// `0x05 || key` form; KeyPair::pub is always the raw 32 bytes.
namespace wa::crypto {
struct KeyPair {
  Bytes priv;  // 32 bytes (clamped scalar)
  Bytes pub;   // 32 bytes, NO 0x05 version prefix
};

KeyPair generateKeyPair();
KeyPair keyPairFromPrivate(const Bytes& priv);            // derive pub from priv
Bytes sharedKey(const Bytes& priv, const Bytes& pub);     // X25519 -> 32 bytes
// XEdDSA, deterministic exactly like curve25519-js `sign(sk, msg)` (which
// libsignal-node/Baileys use): same key + message -> same 64 bytes.
Bytes sign(const Bytes& priv, const Bytes& msg);
bool verify(const Bytes& pub, const Bytes& msg, const Bytes& sig);
Bytes signalPubKey(const Bytes& pub32);                   // prepend 0x05 -> 33 bytes
Bytes rawPubKey(const Bytes& pub);                        // strip 0x05 -> 32 bytes
}  // namespace wa::crypto
