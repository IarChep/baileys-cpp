#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "json.h"
#include "signal/signal_crypto.h"

// Port of Baileys src/Signal/Group/{sender-chain-key,sender-message-key,
// sender-key-state,sender-key-record}.ts.
namespace wa::signal {

class SenderMessageKey {
 public:
  SenderMessageKey(uint32_t iteration, Bytes seed);
  uint32_t getIteration() const { return iteration_; }
  const Bytes& getIv() const { return iv_; }
  const Bytes& getCipherKey() const { return cipherKey_; }
  const Bytes& getSeed() const { return seed_; }

 private:
  uint32_t iteration_;
  Bytes iv_, cipherKey_, seed_;
};

class SenderChainKey {
 public:
  SenderChainKey(uint32_t iteration, Bytes chainKey) : iteration_(iteration), chainKey_(std::move(chainKey)) {}
  uint32_t getIteration() const { return iteration_; }
  SenderMessageKey getSenderMessageKey() const;  // HMAC(chainKey, 0x01)
  SenderChainKey getNext() const;                // HMAC(chainKey, 0x02)
  // Both of the above, with the HMAC key set up once.
  std::pair<SenderMessageKey, SenderChainKey> advance() const;
  const Bytes& getSeed() const { return chainKey_; }

 private:
  uint32_t iteration_;
  Bytes chainKey_;
};

struct SenderKeyStateStructure {
  uint32_t senderKeyId = 0;
  uint32_t chainIteration = 0;
  Bytes chainSeed;
  Bytes signingPublic;
  Bytes signingPrivate;                                       // empty for states learned from someone else's SKDM
  std::vector<std::pair<uint32_t, Bytes>> senderMessageKeys;  // (iteration, seed), oldest first
};

class SenderKeyState {
 public:
  static constexpr size_t kMaxMessageKeys = 2000;

  SenderKeyState(uint32_t id, uint32_t iteration, Bytes chainKey, Bytes signingPublic, Bytes signingPrivate);
  explicit SenderKeyState(SenderKeyStateStructure s) : s_(std::move(s)) {}

  uint32_t getKeyId() const { return s_.senderKeyId; }
  SenderChainKey getSenderChainKey() const { return SenderChainKey(s_.chainIteration, s_.chainSeed); }
  void setSenderChainKey(const SenderChainKey& chainKey);
  Bytes getSigningKeyPublic() const;  // always 33-byte form
  const Bytes& getSigningKeyPrivate() const { return s_.signingPrivate; }
  bool hasSenderMessageKey(uint32_t iteration) const;
  void addSenderMessageKey(const SenderMessageKey& key);
  std::optional<SenderMessageKey> removeSenderMessageKey(uint32_t iteration);
  const SenderKeyStateStructure& getStructure() const { return s_; }

 private:
  SenderKeyStateStructure s_;
};

class SenderKeyRecord {
 public:
  static constexpr size_t kMaxStates = 5;

  bool isEmpty() const { return states_.empty(); }
  // Latest state when keyId is omitted; nullptr when none matches.
  SenderKeyState* getSenderKeyState(std::optional<uint32_t> keyId = std::nullopt);
  void addSenderKeyState(uint32_t id, uint32_t iteration, const Bytes& chainKey, const Bytes& signatureKey);
  void setSenderKeyState(uint32_t id, uint32_t iteration, const Bytes& chainKey, const KeyPair& signingKey);

  // JSON array of state structures, buffers in Baileys BufferJSON form
  // ({"type":"Buffer","data":"<base64>"}). deserialize() also accepts what
  // Baileys itself writes (JSON.stringify: {"type":"Buffer","data":[...]}).
  std::string serialize() const;
  [[nodiscard]] static Result<SenderKeyRecord> deserialize(std::string_view text);  // malformed: error 400

 private:
  std::vector<SenderKeyState> states_;
};

}  // namespace wa::signal
