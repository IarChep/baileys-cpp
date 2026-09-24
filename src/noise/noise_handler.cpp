#include "noise/noise_handler.h"

#include <stdexcept>

#include "crypto/cipher.h"

namespace wa::noise {
namespace {

// "Noise_XX_25519_AESGCM_SHA256\0\0\0\0" — 32 bytes incl. 4 trailing NULs.
const Bytes kNoiseMode = [] {
  const char s[] = "Noise_XX_25519_AESGCM_SHA256";  // 28 chars
  Bytes b(s, s + 28);
  b.insert(b.end(), {0, 0, 0, 0});  // -> 32 bytes
  return b;
}();

constexpr uint32_t kWaCertSerial = 0;
const Bytes kWaCertPublicKey =
    fromHex("142375574d0a587166aae71ebe516437c4a28b73e3695c6ce1f7f9545da8ee6b");

constexpr int kIvLen = 12;

// 12-byte IV with a big-endian counter in bytes 8..11.
Bytes generateIV(uint32_t counter) {
  Bytes iv(kIvLen, 0);
  iv[8] = (counter >> 24) & 0xff;
  iv[9] = (counter >> 16) & 0xff;
  iv[10] = (counter >> 8) & 0xff;
  iv[11] = counter & 0xff;
  return iv;
}

Bytes toBytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

std::string toStr(const Bytes& b) { return std::string(b.begin(), b.end()); }

}  // namespace

NoiseHandler::NoiseHandler(crypto::KeyPair ephemeral, Bytes noiseHeader,
                           std::optional<Bytes> routingInfo,
                           std::optional<Bytes> certRootKey)
    : ephemeral_(std::move(ephemeral)),
      certRootKey_(certRootKey ? std::move(*certRootKey) : kWaCertPublicKey) {
  // NOISE_MODE is exactly 32 bytes -> used directly (no extra sha256).
  hash_ = kNoiseMode;
  salt_ = encKey_ = decKey_ = hash_;

  if (routingInfo) {
    const Bytes& ri = *routingInfo;
    introHeader_.assign({'E', 'D', 0, 1});
    introHeader_.push_back((ri.size() >> 16) & 0xff);
    introHeader_.push_back((ri.size() >> 8) & 0xff);
    introHeader_.push_back(ri.size() & 0xff);
    introHeader_.insert(introHeader_.end(), ri.begin(), ri.end());
    introHeader_.insert(introHeader_.end(), noiseHeader.begin(), noiseHeader.end());
  } else {
    introHeader_ = noiseHeader;
  }

  authenticate(noiseHeader);
  authenticate(ephemeral_.pub);
}

void NoiseHandler::authenticate(const Bytes& data) {
  if (transport_) return;  // pre-transport only
  Bytes buf = hash_;
  buf.insert(buf.end(), data.begin(), data.end());
  hash_ = crypto::sha256(buf);
}

Bytes NoiseHandler::encrypt(const Bytes& plaintext) {
  if (transport_) {
    Bytes out =
        crypto::aesGcmEncrypt(plaintext, txEncKey_, generateIV(writeCounter_++), {});
    return out;
  }
  Bytes result = crypto::aesGcmEncrypt(plaintext, encKey_, generateIV(counter_++), hash_);
  authenticate(result);
  return result;
}

Bytes NoiseHandler::decrypt(const Bytes& ciphertext) {
  if (transport_) {
    return crypto::aesGcmDecrypt(ciphertext, txDecKey_, generateIV(readCounter_++), {});
  }
  Bytes result =
      crypto::aesGcmDecrypt(ciphertext, decKey_, generateIV(counter_++), hash_);
  authenticate(ciphertext);
  return result;
}

void NoiseHandler::mixIntoKey(const Bytes& data) {
  Bytes key = crypto::hkdf(data, 64, salt_, {});
  salt_.assign(key.begin(), key.begin() + 32);
  encKey_.assign(key.begin() + 32, key.end());
  decKey_ = encKey_;
  counter_ = 0;
}

void NoiseHandler::finishInit() {
  Bytes key = crypto::hkdf({}, 64, salt_, {});
  txEncKey_.assign(key.begin(), key.begin() + 32);
  txDecKey_.assign(key.begin() + 32, key.end());
  writeCounter_ = readCounter_ = 0;
  transport_ = true;
}

Bytes NoiseHandler::processHandshake(const proto::HandshakeMessage& serverHello,
                                     const crypto::KeyPair& noiseKey) {
  const auto& sh = serverHello.serverhello();
  const Bytes serverEph = toBytes(sh.ephemeral());

  authenticate(serverEph);
  mixIntoKey(crypto::sharedKey(ephemeral_.priv, serverEph));

  Bytes decStatic = decrypt(toBytes(sh.static_()));
  mixIntoKey(crypto::sharedKey(ephemeral_.priv, decStatic));

  Bytes certDecoded = decrypt(toBytes(sh.payload()));

  proto::CertChain cert;
  if (!cert.ParseFromString(toStr(certDecoded)))
    throw std::runtime_error("invalid noise certificate chain");

  const auto& leaf = cert.leaf();
  const auto& intermediate = cert.intermediate();
  if (!leaf.has_details() || !leaf.has_signature())
    throw std::runtime_error("invalid noise leaf certificate");
  if (!intermediate.has_details() || !intermediate.has_signature())
    throw std::runtime_error("invalid noise intermediate certificate");

  proto::CertChain_NoiseCertificate_Details details;
  if (!details.ParseFromString(intermediate.details()))
    throw std::runtime_error("invalid noise intermediate details");

  bool verify = crypto::verify(toBytes(details.key()), toBytes(leaf.details()),
                               toBytes(leaf.signature()));
  bool verifyIntermediate =
      crypto::verify(certRootKey_, toBytes(intermediate.details()),
                     toBytes(intermediate.signature()));

  if (!verify) throw std::runtime_error("noise certificate signature invalid");
  if (!verifyIntermediate)
    throw std::runtime_error("noise intermediate certificate signature invalid");
  if (details.issuerserial() != kWaCertSerial)
    throw std::runtime_error("certification match failed");

  Bytes keyEnc = encrypt(noiseKey.pub);
  mixIntoKey(crypto::sharedKey(noiseKey.priv, serverEph));
  return keyEnc;
}

Bytes NoiseHandler::encodeFrame(const Bytes& data) {
  Bytes payload = transport_ ? encrypt(data) : data;
  const size_t len = payload.size();

  Bytes frame;
  if (!sentIntro_) {
    frame.insert(frame.end(), introHeader_.begin(), introHeader_.end());
    sentIntro_ = true;
  }
  frame.push_back((len >> 16) & 0xff);
  frame.push_back((len >> 8) & 0xff);
  frame.push_back(len & 0xff);
  frame.insert(frame.end(), payload.begin(), payload.end());
  return frame;
}

void NoiseHandler::processData(const std::function<void(Bytes)>& onFrame) {
  while (true) {
    if (inBytes_.size() < 3) return;
    size_t size = (inBytes_[0] << 16) | (inBytes_[1] << 8) | inBytes_[2];
    if (inBytes_.size() < size + 3) return;

    Bytes frame(inBytes_.begin() + 3, inBytes_.begin() + 3 + size);
    inBytes_.erase(inBytes_.begin(), inBytes_.begin() + 3 + size);

    if (transport_) frame = decrypt(frame);
    onFrame(frame);
  }
}

void NoiseHandler::decodeFrame(const Bytes& newData,
                               const std::function<void(Bytes)>& onFrame) {
  inBytes_.insert(inBytes_.end(), newData.begin(), newData.end());
  processData(onFrame);
}

}  // namespace wa::noise
