#include "signal/signal_crypto.h"

#include <algorithm>
#include <stdexcept>

#include "crypto/cipher.h"
#include "crypto/curve.h"
#include "signal/errors.h"

namespace wa::signal {

Bytes toBytes(std::string_view s) { return Bytes(s.begin(), s.end()); }

KeyPair generateKeyPair() {
  crypto::KeyPair kp = crypto::generateKeyPair();
  return KeyPair{crypto::signalPubKey(kp.pub), std::move(kp.priv)};
}

Bytes calculateAgreement(const Bytes& pubKey, const Bytes& privKey) {
  if (privKey.size() != 32) throw SignalError("Incorrect private key length");
  return crypto::sharedKey(privKey, pubKey);  // rawPubKey() validates 32/33-byte forms
}

Bytes calculateSignature(const Bytes& privKey, const Bytes& message) {
  if (privKey.size() != 32) throw SignalError("Incorrect private key length");
  return crypto::sign(privKey, message);
}

bool verifySignature(const Bytes& pubKey, const Bytes& message, const Bytes& signature) {
  if (signature.size() != 64) throw SignalError("Invalid signature");
  return crypto::verify(pubKey, message, signature);
}

Bytes encrypt(const Bytes& key, const Bytes& data, const Bytes& iv) {
  return crypto::aesCbcEncrypt(data, key, iv);
}

Bytes decrypt(const Bytes& key, const Bytes& data, const Bytes& iv) {
  return crypto::aesCbcDecrypt(data, key, iv);
}

Bytes calculateMAC(const Bytes& key, const Bytes& data) { return crypto::hmacSha256(key, data); }

Bytes hash(const Bytes& data) { return crypto::sha512(data); }

// crypto.js deriveSecrets: RFC 5869 extract + the first `chunks` expand blocks.
std::vector<Bytes> deriveSecrets(const Bytes& input, const Bytes& salt, const Bytes& info,
                                 int chunks) {
  if (salt.size() != 32) throw SignalError("Got salt of incorrect length");
  if (chunks < 1 || chunks > 3) throw SignalError("Invalid chunk count");
  const Bytes prk = calculateMAC(salt, input);
  std::vector<Bytes> out;
  Bytes prev;
  for (int i = 1; i <= chunks; ++i) {
    Bytes block = prev;
    block.insert(block.end(), info.begin(), info.end());
    block.push_back(static_cast<uint8_t>(i));
    prev = calculateMAC(prk, block);
    out.push_back(prev);
  }
  return out;
}

void verifyMAC(const Bytes& data, const Bytes& key, const Bytes& mac, size_t length) {
  Bytes calculated = calculateMAC(key, data);
  calculated.resize(std::min(calculated.size(), length));
  if (mac.size() != length || calculated.size() != length) throw SignalError("Bad MAC length");
  if (!crypto::constantTimeEqual(mac, calculated)) throw SignalError("Bad MAC");
}

}  // namespace wa::signal
