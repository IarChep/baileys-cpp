#include "signal/keyhelper.h"

#include "crypto/cipher.h"
#include "signal/errors.h"

namespace wa::signal {

KeyPair generateIdentityKeyPair() { return generateKeyPair(); }

uint32_t generateRegistrationId() {
  // Uint16Array.from(randomBytes(2))[0] takes the FIRST byte only (a quirk of
  // the JS); any 14-bit random value is equivalent on the wire.
  Bytes b = crypto::randomBytes(2);
  return ((static_cast<uint32_t>(b[0]) << 8) | b[1]) & 0x3fff;
}

SignedPreKey generateSignedPreKey(const KeyPair& identityKeyPair, uint32_t signedKeyId) {
  if (identityKeyPair.privKey.size() != 32 || identityKeyPair.pubKey.size() != 33)
    throw SignalError("Invalid argument for identityKeyPair");
  KeyPair keyPair = generateKeyPair();
  Bytes sig = calculateSignature(identityKeyPair.privKey, keyPair.pubKey);
  return SignedPreKey{signedKeyId, std::move(keyPair), std::move(sig)};
}

PreKey generatePreKey(uint32_t keyId) { return PreKey{keyId, generateKeyPair()}; }

}  // namespace wa::signal
