#pragma once
#include <functional>
#include <optional>

#include "wa_proto.h"
#include "common.h"
#include "crypto/curve.h"
#include "wa_error.h"

namespace wa::noise {

// Port of Baileys/src/Utils/noise-handler.ts — Noise_XX_25519_AESGCM_SHA256.
// Pre-transport: handshake with a running hash + single counter (aad = hash).
// Post-transport (after finishInit): per-direction counters, empty aad.
class NoiseHandler {
 public:
  // certRootKey: pinned key that must sign the intermediate cert; defaults to
  // WA_CERT_DETAILS.PUBLIC_KEY (tests pass their own).
  NoiseHandler(crypto::KeyPair ephemeral, Bytes noiseHeader, std::optional<Bytes> routingInfo = std::nullopt,
               std::optional<Bytes> certRootKey = std::nullopt);

  // -> keyEnc. A server hello that does not decrypt, or a certificate chain that
  // does not verify, is an error 400 ("noise").
  [[nodiscard]] Result<Bytes> processHandshake(const proto::HandshakeMessage& serverHello,
                                               const crypto::KeyPair& noiseKey);
  Bytes encrypt(const Bytes& plaintext);
  [[nodiscard]] Result<Bytes> decrypt(const Bytes& ciphertext);
  void finishInit();
  Bytes encodeFrame(const Bytes& data);
  // Feeds bytes; invokes onFrame with each complete frame payload
  // (raw pre-transport, decrypted post-transport). Stops at a frame that does not decrypt.
  [[nodiscard]] Result<void> decodeFrame(const Bytes& newData, const std::function<void(Bytes)>& onFrame);

 private:
  void authenticate(const Bytes& data);
  void mixIntoKey(const Bytes& data);
  Result<void> processData(const std::function<void(Bytes)>& onFrame);

  crypto::KeyPair ephemeral_;
  Bytes certRootKey_;
  Bytes hash_, salt_, encKey_, decKey_;
  uint32_t counter_ = 0;
  Bytes introHeader_;
  bool sentIntro_ = false;
  Bytes inBytes_;

  bool transport_ = false;
  Bytes txEncKey_, txDecKey_;
  uint32_t writeCounter_ = 0, readCounter_ = 0;
};

}  // namespace wa::noise
