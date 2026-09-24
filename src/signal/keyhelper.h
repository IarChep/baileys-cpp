#pragma once
#include <cstdint>

#include "signal/signal_crypto.h"

// libsignal-node src/keyhelper.js
namespace wa::signal {

struct SignedPreKey {
  uint32_t keyId;
  KeyPair keyPair;
  Bytes signature;  // XEdDSA(identity.priv, keyPair.pubKey (33 bytes))
};

struct PreKey {
  uint32_t keyId;
  KeyPair keyPair;
};

KeyPair generateIdentityKeyPair();
uint32_t generateRegistrationId();  // 14 bits
SignedPreKey generateSignedPreKey(const KeyPair& identityKeyPair, uint32_t signedKeyId);
PreKey generatePreKey(uint32_t keyId);

}  // namespace wa::signal
