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

Result<Bytes> calculateAgreement(const Bytes& pubKey, const Bytes& privKey) {
  if (privKey.size() != 32) return signalError("Incorrect private key length");  // a stored prekey
  return crypto::sharedKey(privKey, pubKey);  // rawPubKey() validates 32/33-byte forms
}

Bytes calculateSignature(const Bytes& privKey, const Bytes& message) {
  if (privKey.size() != 32) throw std::invalid_argument("Incorrect private key length");
  return crypto::sign(privKey, message);
}

bool verifySignature(const Bytes& pubKey, const Bytes& message, const Bytes& signature) {
  if (signature.size() != 64) return false;
  return crypto::verify(pubKey, message, signature);
}

Bytes encrypt(const Bytes& key, const Bytes& data, const Bytes& iv) { return crypto::aesCbcEncrypt(data, key, iv); }

Result<Bytes> decrypt(const Bytes& key, const Bytes& data, const Bytes& iv) { return crypto::aesCbcDecrypt(data, key, iv); }

Bytes calculateMAC(const Bytes& key, const Bytes& data) { return crypto::hmacSha256(key, data); }

Bytes hash(const Bytes& data) { return crypto::sha512(data); }

// crypto.js deriveSecrets: RFC 5869 extract + the first `chunks` expand blocks.
std::vector<Bytes> deriveSecrets(const Bytes& input, const Bytes& salt, const Bytes& info, int chunks) {
  if (salt.size() != 32) throw std::invalid_argument("Got salt of incorrect length");
  if (chunks < 1 || chunks > 3) throw std::invalid_argument("Invalid chunk count");
  // Signal mostly derives with an all-zero salt: a public constant, so its
  // HMAC key state is prepared once.
  static const crypto::HmacSha256 kZeroSaltHmac(Bytes(32, 0));
  const bool zeroSalt = std::all_of(salt.begin(), salt.end(), [](uint8_t b) { return b == 0; });
  const crypto::HmacSha256 prk(zeroSalt ? kZeroSaltHmac.mac(input) : crypto::HmacSha256(salt).mac(input));
  std::vector<Bytes> out;
  out.reserve(static_cast<size_t>(chunks));
  for (int i = 1; i <= chunks; ++i) {
    const uint8_t counter[1] = {static_cast<uint8_t>(i)};
    out.push_back(prk.mac({i > 1 ? std::span<const uint8_t>(out.back()) : std::span<const uint8_t>(), info, counter}));
  }
  return out;
}

Result<void> verifyMAC(const Bytes& data, const Bytes& key, const Bytes& mac, size_t length) {
  Bytes calculated = calculateMAC(key, data);
  calculated.resize(std::min(calculated.size(), length));
  if (mac.size() != length || calculated.size() != length) return signalError("Bad MAC length");
  if (!crypto::constantTimeEqual(mac, calculated)) return signalError("Bad MAC");
  return {};
}

}  // namespace wa::signal
