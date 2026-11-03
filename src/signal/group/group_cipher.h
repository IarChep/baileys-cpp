#pragma once
#include <string>

#include "signal/group/sender_key_state.h"
#include "signal/protocol_address.h"

// Port of Baileys src/Signal/Group/{sender-key-name,sender-key-message,
// sender-key-distribution-message,group_cipher,group-session-builder,keyhelper}.ts
namespace wa::signal {

// "<groupId>::<sender id>::<sender device>" — the sender-key store key.
struct SenderKeyName {
  std::string groupId;
  ProtocolAddress sender;
  std::string serialize() const { return groupId + "::" + sender.id + "::" + std::to_string(sender.deviceId); }
  std::string toString() const { return serialize(); }
};

// Implemented by the app; loadSenderKey returns an empty record when missing
// (as Baileys' signalStorage does), an error when the stored one is unreadable.
class SenderKeyStore {
 public:
  virtual ~SenderKeyStore() = default;
  virtual Result<SenderKeyRecord> loadSenderKey(const SenderKeyName& name) = 0;
  virtual void storeSenderKey(const SenderKeyName& name, const SenderKeyRecord& record) = 0;
};

// version(0x33) || proto SenderKeyMessage || XEdDSA signature(64)
class SenderKeyMessage {
 public:
  static constexpr size_t kSignatureLength = 64;
  static constexpr int kCurrentVersion = 3;

  SenderKeyMessage(uint32_t keyId, uint32_t iteration, const Bytes& ciphertext, const Bytes& signaturePrivateKey);
  [[nodiscard]] static Result<SenderKeyMessage> parse(const Bytes& serialized);

  uint32_t getKeyId() const { return keyId_; }
  uint32_t getIteration() const { return iteration_; }
  const Bytes& getCipherText() const { return ciphertext_; }
  int getMessageVersion() const { return messageVersion_; }
  [[nodiscard]] Result<void> verifySignature(const Bytes& signatureKey) const;  // "Invalid signature!"
  const Bytes& serialize() const { return serialized_; }
  static constexpr int getType() { return 4; }

 private:
  SenderKeyMessage() = default;
  int messageVersion_ = kCurrentVersion;
  uint32_t keyId_ = 0, iteration_ = 0;
  Bytes ciphertext_, signature_, serialized_;
};

// version(0x33) || proto SenderKeyDistributionMessage
class SenderKeyDistributionMessage {
 public:
  SenderKeyDistributionMessage(uint32_t id, uint32_t iteration, Bytes chainKey, Bytes signatureKey);
  [[nodiscard]] static Result<SenderKeyDistributionMessage> parse(const Bytes& serialized);

  uint32_t getId() const { return id_; }
  uint32_t getIteration() const { return iteration_; }
  const Bytes& getChainKey() const { return chainKey_; }
  const Bytes& getSignatureKey() const { return signatureKey_; }
  const Bytes& serialize() const { return serialized_; }
  static constexpr int getType() { return 5; }

 private:
  SenderKeyDistributionMessage() = default;
  uint32_t id_ = 0, iteration_ = 0;
  Bytes chainKey_, signatureKey_, serialized_;
};

class GroupCipher {
 public:
  GroupCipher(SenderKeyStore& store, SenderKeyName name) : store_(store), name_(std::move(name)) {}
  [[nodiscard]] Result<Bytes> encrypt(const Bytes& paddedPlaintext);
  [[nodiscard]] Result<Bytes> decrypt(const Bytes& senderKeyMessageBytes);

 private:
  static Result<SenderMessageKey> getSenderKey(SenderKeyState& state, uint32_t iteration);
  SenderKeyStore& store_;
  SenderKeyName name_;
};

class GroupSessionBuilder {
 public:
  explicit GroupSessionBuilder(SenderKeyStore& store) : store_(store) {}
  // Installs a sender's key from their distribution message.
  [[nodiscard]] Result<void> process(const SenderKeyName& name, const SenderKeyDistributionMessage& message);
  // Creates our own sender key for the group if needed; returns the SKDM to send.
  [[nodiscard]] Result<SenderKeyDistributionMessage> create(const SenderKeyName& name);

 private:
  SenderKeyStore& store_;
};

// keyhelper.ts
Bytes generateSenderKey();       // 32 random bytes
uint32_t generateSenderKeyId();  // [0, 2^31 - 1)
KeyPair generateSenderSigningKey();

}  // namespace wa::signal
