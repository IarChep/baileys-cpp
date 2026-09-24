#include "auth/creds.h"
#include "crypto/cipher.h"

namespace wa::auth {

uint32_t generateRegistrationId() {
  Bytes b = crypto::randomBytes(2);
  uint16_t v = (static_cast<uint16_t>(b[0]) << 8) | b[1];  // big-endian Uint16
  return v & 0x3fff;
}

SignedPreKey signedKeyPair(const crypto::KeyPair& identity, uint32_t keyId) {
  crypto::KeyPair preKey = crypto::generateKeyPair();
  Bytes signature = crypto::sign(identity.priv, crypto::signalPubKey(preKey.pub));
  return SignedPreKey{keyId, preKey, signature, std::nullopt};
}

AuthCreds initAuthCreds() {
  AuthCreds c;
  c.noiseKey = crypto::generateKeyPair();
  c.pairingEphemeralKeyPair = crypto::generateKeyPair();
  c.signedIdentityKey = crypto::generateKeyPair();
  c.signedPreKey = signedKeyPair(c.signedIdentityKey, 1);
  c.registrationId = generateRegistrationId();
  c.advSecretKey = base64Encode(crypto::randomBytes(32));
  c.registered = false;
  c.nextPreKeyId = 1;
  c.firstUnuploadedPreKeyId = 1;
  return c;
}

}  // namespace wa::auth
