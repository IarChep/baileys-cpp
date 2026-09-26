#include "signal/session_cipher.h"

#include "WAProto.pb.h"
#include "crypto/cipher.h"
#include "signal/errors.h"
#include "signal/session_builder.h"

namespace wa::signal {
namespace {

constexpr uint8_t kVersionByte = (SessionCipher::kVersion << 4) | SessionCipher::kVersion;  // 0x33
const Bytes kZeroSalt(32, 0);

Bytes str(const std::string& s) { return Bytes(s.begin(), s.end()); }
std::string bin(const Bytes& b) { return std::string(b.begin(), b.end()); }

// _decodeTupleByte + the "min version > 3 or max version < 3" check.
void checkVersion(const Bytes& data, const char* what) {
  if (data.empty()) throw SignalError(std::string("Incompatible version number on ") + what);
  const int max = data[0] >> 4, min = data[0] & 0xf;
  if (min > 3 || max < 3) throw SignalError(std::string("Incompatible version number on ") + what);
}

// Buffer.alloc(len + 33*2 + 1) with the two identity keys at fixed offsets.
Bytes macInput(const Bytes& first, const Bytes& second, const Bytes& proto) {
  Bytes in(proto.size() + 33 * 2 + 1, 0);
  std::copy_n(first.begin(), std::min<size_t>(first.size(), 33), in.begin());
  std::copy_n(second.begin(), std::min<size_t>(second.size(), 33), in.begin() + 33);
  in[33 * 2] = kVersionByte;
  std::copy(proto.begin(), proto.end(), in.begin() + 33 * 2 + 1);
  return in;
}

Bytes first16(const Bytes& b) { return Bytes(b.begin(), b.begin() + 16); }

}  // namespace

void SessionCipher::storeRecord(SessionRecord& record) {
  record.removeOldSessions();
  storage_.storeSession(addr_.toString(), record);
}

EncryptResult SessionCipher::encrypt(const Bytes& data) {
  const KeyPair ourIdentityKey = storage_.getOurIdentity();
  std::optional<SessionRecord> record = getRecord();
  if (!record) throw SessionError("No sessions");
  SessionEntry* session = record->getOpenSession();
  if (!session) throw SessionError("No open session");
  const Bytes remoteIdentityKey = session->indexInfo.remoteIdentityKey;
  if (!storage_.isTrustedIdentity(addr_.id, remoteIdentityKey))
    throw UntrustedIdentityKeyError(addr_.id, remoteIdentityKey);

  Chain* chain = session->getChain(session->currentRatchet.ephemeralKeyPair.pubKey);
  if (!chain) throw SessionError("No sending chain");
  if (chain->chainType == ChainType::Receiving) throw SignalError("Tried to encrypt on a receiving chain");
  fillMessageKeys(*chain, chain->chainKey.counter + 1);
  const int64_t counter = chain->chainKey.counter;
  const std::vector<Bytes> keys =
      deriveSecrets(chain->messageKeys.at(counter), kZeroSalt, toBytes("WhisperMessageKeys"));
  chain->messageKeys.erase(counter);

  proto::SignalMessage msg;
  msg.set_ratchetkey(bin(session->currentRatchet.ephemeralKeyPair.pubKey));
  msg.set_counter(static_cast<uint32_t>(counter));
  msg.set_previouscounter(static_cast<uint32_t>(session->currentRatchet.previousCounter));
  msg.set_ciphertext(bin(signal::encrypt(keys[0], data, first16(keys[2]))));
  const Bytes msgBuf = str(msg.SerializeAsString());

  const Bytes mac =
      calculateMAC(keys[1], macInput(ourIdentityKey.pubKey, session->indexInfo.remoteIdentityKey, msgBuf));
  Bytes result{kVersionByte};
  result.insert(result.end(), msgBuf.begin(), msgBuf.end());
  result.insert(result.end(), mac.begin(), mac.begin() + 8);

  // Capture what we still need before storeRecord() may prune sessions.
  const std::optional<PendingPreKey> pending = session->pendingPreKey;
  const std::optional<uint32_t> registrationId = session->registrationId;
  storeRecord(*record);

  if (!pending) return EncryptResult{1, std::move(result), registrationId};

  proto::PreKeySignalMessage preKeyMsg;
  preKeyMsg.set_identitykey(bin(ourIdentityKey.pubKey));
  preKeyMsg.set_registrationid(storage_.getOurRegistrationId());
  preKeyMsg.set_basekey(bin(pending->baseKey));
  preKeyMsg.set_signedprekeyid(pending->signedKeyId);
  preKeyMsg.set_message(bin(result));
  if (pending->preKeyId && *pending->preKeyId) preKeyMsg.set_prekeyid(*pending->preKeyId);
  Bytes body{kVersionByte};
  const std::string encoded = preKeyMsg.SerializeAsString();
  body.insert(body.end(), encoded.begin(), encoded.end());
  return EncryptResult{3, std::move(body), registrationId};
}

SessionCipher::Decrypted SessionCipher::decryptWithSessions(const Bytes& data,
                                                            const std::vector<SessionEntry*>& sessions) {
  if (sessions.empty()) throw SessionError("No sessions available");
  // Try each session, most recently used first; a failed attempt may still
  // have advanced that session's chains, exactly as in libsignal-node.
  for (SessionEntry* session : sessions) {
    try {
      Bytes plaintext = doDecryptWhisperMessage(data, session);
      session->indexInfo.used = nowMs();
      return Decrypted{session, std::move(plaintext)};
    } catch (const std::exception&) {}
  }
  throw SessionError("No matching sessions found for message");
}

Bytes SessionCipher::decryptWhisperMessage(const Bytes& data) {
  std::optional<SessionRecord> record = getRecord();
  if (!record) throw SessionError("No session record");
  Decrypted result = decryptWithSessions(data, record->getSessions());
  const Bytes remoteIdentityKey = result.session->indexInfo.remoteIdentityKey;
  if (!storage_.isTrustedIdentity(addr_.id, remoteIdentityKey))
    throw UntrustedIdentityKeyError(addr_.id, remoteIdentityKey);
  // Decrypting with a closed session is fine (backlog after a session reset).
  storeRecord(*record);
  return std::move(result.plaintext);
}

Bytes SessionCipher::decryptPreKeyWhisperMessage(const Bytes& data) {
  checkVersion(data, "PreKeyWhisperMessage");
  std::optional<SessionRecord> loaded = getRecord();
  proto::PreKeySignalMessage preKeyProto;
  if (!preKeyProto.ParseFromArray(data.data() + 1, static_cast<int>(data.size() - 1)))
    throw SignalError("Invalid PreKeyWhisperMessage");
  SessionRecord record = loaded ? std::move(*loaded) : SessionRecord();

  SessionBuilder builder(storage_, addr_);
  const std::optional<uint32_t> preKeyId = builder.initIncoming(record, preKeyProto);
  SessionEntry* session = record.getSession(str(preKeyProto.basekey()));
  Bytes plaintext = doDecryptWhisperMessage(str(preKeyProto.message()), session);
  storeRecord(record);
  if (preKeyId && *preKeyId) storage_.removePreKey(*preKeyId);
  return plaintext;
}

Bytes SessionCipher::doDecryptWhisperMessage(const Bytes& messageBuffer, SessionEntry* session) {
  if (!session) throw SignalError("session required");
  checkVersion(messageBuffer, "WhisperMessage");
  if (messageBuffer.size() < 1 + 8) throw SignalError("WhisperMessage too short");
  const Bytes messageProto(messageBuffer.begin() + 1, messageBuffer.end() - 8);
  proto::SignalMessage message;
  if (!message.ParseFromArray(messageProto.data(), static_cast<int>(messageProto.size())))
    throw SignalError("Invalid WhisperMessage");
  const Bytes ephemeralKey = str(message.ratchetkey());

  maybeStepRatchet(*session, ephemeralKey, message.previouscounter());
  Chain* chain = session->getChain(ephemeralKey);
  if (!chain) throw SessionError("No receiving chain");
  if (chain->chainType == ChainType::Sending) throw SignalError("Tried to decrypt on a sending chain");
  fillMessageKeys(*chain, message.counter());
  auto it = chain->messageKeys.find(message.counter());
  if (it == chain->messageKeys.end())
    // Most likely already decrypted once (e.g. restart before the server got our ack).
    throw MessageCounterError("Key used already or never filled");
  const Bytes messageKey = it->second;
  chain->messageKeys.erase(it);

  const std::vector<Bytes> keys = deriveSecrets(messageKey, kZeroSalt, toBytes("WhisperMessageKeys"));
  const KeyPair ourIdentityKey = storage_.getOurIdentity();
  // Most likely failure point when the session does not match; not corruption.
  verifyMAC(macInput(session->indexInfo.remoteIdentityKey, ourIdentityKey.pubKey, messageProto), keys[1],
            Bytes(messageBuffer.end() - 8, messageBuffer.end()), 8);
  Bytes plaintext = signal::decrypt(keys[0], str(message.ciphertext()), first16(keys[2]));
  session->pendingPreKey.reset();
  return plaintext;
}

void SessionCipher::fillMessageKeys(Chain& chain, int64_t counter) {
  if (chain.chainKey.counter >= counter) return;
  if (counter - chain.chainKey.counter > 2000) throw SessionError("Over 2000 messages into the future!");
  while (chain.chainKey.counter < counter) {
    if (!chain.chainKey.key) throw SessionError("Chain closed");
    const crypto::HmacSha256 key(*chain.chainKey.key);
    static constexpr uint8_t kMessageKeySeed[] = {1}, kChainKeySeed[] = {2};
    chain.messageKeys[chain.chainKey.counter + 1] = key.mac(kMessageKeySeed);
    chain.chainKey.key = key.mac(kChainKeySeed);
    chain.chainKey.counter += 1;
  }
}

void SessionCipher::maybeStepRatchet(SessionEntry& session, const Bytes& remoteKey, int64_t previousCounter) {
  if (session.getChain(remoteKey)) return;
  CurrentRatchet& ratchet = session.currentRatchet;
  if (Chain* previousRatchet = session.getChain(ratchet.lastRemoteEphemeralKey)) {
    fillMessageKeys(*previousRatchet, previousCounter);
    previousRatchet->chainKey.key.reset();  // close
  }
  calculateRatchet(session, remoteKey, false);
  // Now swap the ephemeral key and calculate the new sending chain.
  if (Chain* prevCounter = session.getChain(ratchet.ephemeralKeyPair.pubKey)) {
    ratchet.previousCounter = prevCounter->chainKey.counter;
    session.deleteChain(ratchet.ephemeralKeyPair.pubKey);
  }
  ratchet.ephemeralKeyPair = generateKeyPair();
  calculateRatchet(session, remoteKey, true);
  ratchet.lastRemoteEphemeralKey = remoteKey;
}

void SessionCipher::calculateRatchet(SessionEntry& session, const Bytes& remoteKey, bool sending) {
  CurrentRatchet& ratchet = session.currentRatchet;
  const Bytes sharedSecret = calculateAgreement(remoteKey, ratchet.ephemeralKeyPair.privKey);
  const std::vector<Bytes> masterKey = deriveSecrets(sharedSecret, ratchet.rootKey, toBytes("WhisperRatchet"), 2);
  Chain chain;
  chain.chainKey = ChainKey{-1, masterKey[1]};
  chain.chainType = sending ? ChainType::Sending : ChainType::Receiving;
  session.addChain(sending ? ratchet.ephemeralKeyPair.pubKey : remoteKey, std::move(chain));
  ratchet.rootKey = masterKey[0];
}

bool SessionCipher::hasOpenSession() {
  std::optional<SessionRecord> record = getRecord();
  return record && record->haveOpenSession();
}

void SessionCipher::closeOpenSession() {
  std::optional<SessionRecord> record = getRecord();
  if (!record) return;
  if (SessionEntry* open = record->getOpenSession()) {
    record->closeSession(*open);
    storeRecord(*record);
  }
}

}  // namespace wa::signal
