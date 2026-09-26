#include "signal/group/group_cipher.h"

#include "WAProto.pb.h"
#include "crypto/cipher.h"
#include "signal/errors.h"

namespace wa::signal {
namespace {
constexpr uint8_t kVersionByte = (SenderKeyMessage::kCurrentVersion << 4) | SenderKeyMessage::kCurrentVersion;
Bytes str(const std::string& s) { return Bytes(s.begin(), s.end()); }
std::string bin(const Bytes& b) { return std::string(b.begin(), b.end()); }
}  // namespace

// ------------------------------------------------------------ SenderKeyMessage

SenderKeyMessage::SenderKeyMessage(uint32_t keyId, uint32_t iteration, const Bytes& ciphertext,
                                   const Bytes& signaturePrivateKey)
    : keyId_(keyId), iteration_(iteration), ciphertext_(ciphertext) {
  proto::SenderKeyMessage m;
  m.set_id(keyId);
  m.set_iteration(iteration);
  m.set_ciphertext(bin(ciphertext));
  serialized_ = Bytes{kVersionByte};
  const std::string encoded = m.SerializeAsString();
  serialized_.insert(serialized_.end(), encoded.begin(), encoded.end());
  signature_ = calculateSignature(signaturePrivateKey, serialized_);
  serialized_.insert(serialized_.end(), signature_.begin(), signature_.end());
}

SenderKeyMessage SenderKeyMessage::parse(const Bytes& serialized) {
  if (serialized.size() < 1 + kSignatureLength) throw SignalError("SenderKeyMessage too short");
  SenderKeyMessage out;
  out.serialized_ = serialized;
  out.messageVersion_ = serialized[0] >> 4;
  proto::SenderKeyMessage m;
  if (!m.ParseFromArray(serialized.data() + 1, static_cast<int>(serialized.size() - 1 - kSignatureLength)))
    throw SignalError("Invalid SenderKeyMessage");
  out.keyId_ = m.id();
  out.iteration_ = m.iteration();
  out.ciphertext_ = str(m.ciphertext());
  out.signature_.assign(serialized.end() - kSignatureLength, serialized.end());
  return out;
}

void SenderKeyMessage::verifySignature(const Bytes& signatureKey) const {
  const Bytes part1(serialized_.begin(), serialized_.end() - kSignatureLength);
  if (!signal::verifySignature(signatureKey, part1, signature_)) throw SignalError("Invalid signature!");
}

// ------------------------------------------------ SenderKeyDistributionMessage

SenderKeyDistributionMessage::SenderKeyDistributionMessage(uint32_t id, uint32_t iteration, Bytes chainKey,
                                                           Bytes signatureKey)
    : id_(id), iteration_(iteration), chainKey_(std::move(chainKey)), signatureKey_(std::move(signatureKey)) {
  proto::SenderKeyDistributionMessage m;
  m.set_id(id_);
  m.set_iteration(iteration_);
  m.set_chainkey(bin(chainKey_));
  m.set_signingkey(bin(signatureKey_));
  serialized_ = Bytes{kVersionByte};
  const std::string encoded = m.SerializeAsString();
  serialized_.insert(serialized_.end(), encoded.begin(), encoded.end());
}

SenderKeyDistributionMessage SenderKeyDistributionMessage::parse(const Bytes& serialized) {
  if (serialized.empty()) throw SignalError("Empty SenderKeyDistributionMessage");
  proto::SenderKeyDistributionMessage m;
  if (!m.ParseFromArray(serialized.data() + 1, static_cast<int>(serialized.size() - 1)))
    throw SignalError("Invalid SenderKeyDistributionMessage");
  SenderKeyDistributionMessage out;
  out.serialized_ = serialized;
  out.id_ = m.id();
  out.iteration_ = m.iteration();
  out.chainKey_ = str(m.chainkey());
  out.signatureKey_ = str(m.signingkey());
  return out;
}

// ----------------------------------------------------------------- GroupCipher

Bytes GroupCipher::encrypt(const Bytes& paddedPlaintext) {
  SenderKeyRecord record = store_.loadSenderKey(name_);
  SenderKeyState* state = record.getSenderKeyState();
  if (!state) throw SignalError("No session to encrypt message");

  // Baileys quirk kept for parity: after the first message the sender skips
  // one iteration each time (the skipped key is stored, receivers cope).
  const uint32_t iteration = state->getSenderChainKey().getIteration();
  SenderMessageKey senderKey = getSenderKey(*state, iteration == 0 ? 0 : iteration + 1);
  Bytes ciphertext;
  try {
    ciphertext = signal::encrypt(senderKey.getCipherKey(), paddedPlaintext, senderKey.getIv());
  } catch (const std::exception&) {
    throw SignalError("InvalidMessageException");
  }
  SenderKeyMessage message(state->getKeyId(), senderKey.getIteration(), ciphertext, state->getSigningKeyPrivate());
  store_.storeSenderKey(name_, record);
  return message.serialize();
}

Bytes GroupCipher::decrypt(const Bytes& senderKeyMessageBytes) {
  SenderKeyRecord record = store_.loadSenderKey(name_);
  SenderKeyMessage message = SenderKeyMessage::parse(senderKeyMessageBytes);
  SenderKeyState* state = record.getSenderKeyState(message.getKeyId());
  if (!state) throw SignalError("No session found to decrypt message");

  message.verifySignature(state->getSigningKeyPublic());
  SenderMessageKey senderKey = getSenderKey(*state, message.getIteration());
  Bytes plaintext;
  try {
    plaintext = signal::decrypt(senderKey.getCipherKey(), message.getCipherText(), senderKey.getIv());
  } catch (const std::exception&) {
    throw SignalError("InvalidMessageException");
  }
  store_.storeSenderKey(name_, record);
  return plaintext;
}

SenderMessageKey GroupCipher::getSenderKey(SenderKeyState& state, uint32_t iteration) {
  SenderChainKey chainKey = state.getSenderChainKey();
  if (chainKey.getIteration() > iteration) {
    if (state.hasSenderMessageKey(iteration)) {
      std::optional<SenderMessageKey> key = state.removeSenderMessageKey(iteration);
      if (!key) throw SignalError("No sender message key found for iteration");
      return *key;
    }
    throw SignalError("Received message with old counter: " + std::to_string(chainKey.getIteration()) + ", " +
                      std::to_string(iteration));
  }
  if (iteration - chainKey.getIteration() > 2000) throw SignalError("Over 2000 messages into the future!");
  while (chainKey.getIteration() < iteration) {
    auto [skipped, next] = chainKey.advance();
    state.addSenderMessageKey(std::move(skipped));
    chainKey = std::move(next);
  }
  auto [messageKey, next] = chainKey.advance();
  state.setSenderChainKey(next);
  return std::move(messageKey);
}

// --------------------------------------------------------- GroupSessionBuilder

void GroupSessionBuilder::process(const SenderKeyName& name, const SenderKeyDistributionMessage& message) {
  SenderKeyRecord record = store_.loadSenderKey(name);
  record.addSenderKeyState(message.getId(), message.getIteration(), message.getChainKey(), message.getSignatureKey());
  store_.storeSenderKey(name, record);
}

SenderKeyDistributionMessage GroupSessionBuilder::create(const SenderKeyName& name) {
  SenderKeyRecord record = store_.loadSenderKey(name);
  if (record.isEmpty()) {
    record.setSenderKeyState(generateSenderKeyId(), 0, generateSenderKey(), generateSenderSigningKey());
    store_.storeSenderKey(name, record);
  }
  SenderKeyState* state = record.getSenderKeyState();
  if (!state) throw SignalError("No session state available");
  const SenderChainKey chainKey = state->getSenderChainKey();
  return SenderKeyDistributionMessage(state->getKeyId(), chainKey.getIteration(), chainKey.getSeed(),
                                      state->getSigningKeyPublic());
}

// -------------------------------------------------------------------- keyhelper

Bytes generateSenderKey() { return crypto::randomBytes(32); }

uint32_t generateSenderKeyId() {
  // crypto.randomInt(2147483647): uniform in [0, 2^31 - 1).
  for (;;) {
    Bytes b = crypto::randomBytes(4);
    const uint32_t v = ((uint32_t(b[0]) << 24) | (uint32_t(b[1]) << 16) | (uint32_t(b[2]) << 8) | b[3]) & 0x7fffffff;
    if (v < 2147483647u) return v;
  }
}

KeyPair generateSenderSigningKey() { return generateKeyPair(); }

}  // namespace wa::signal
