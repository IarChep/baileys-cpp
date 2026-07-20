#pragma once
#include "common.h"

namespace wa::crypto {
struct KeyPair {
  Bytes priv;  // 32 bytes
  Bytes pub;   // 32 bytes, NO 0x05 version prefix
};

KeyPair generateKeyPair();
Bytes sharedKey(const Bytes& priv, const Bytes& pub32);  // ECDH -> 32 bytes
Bytes sign(const Bytes& priv, const Bytes& msg);          // XEdDSA -> 64 bytes
bool verify(const Bytes& pub32, const Bytes& msg, const Bytes& sig);
Bytes signalPubKey(const Bytes& pub32);                   // prepend 0x05 -> 33 bytes
}  // namespace wa::crypto
