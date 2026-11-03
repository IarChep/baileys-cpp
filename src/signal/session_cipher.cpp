#include "signal/session_cipher.h"

#include "wa_proto.h"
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
Result<void> checkVersion(const Bytes& data, const char* what) {
  if (data.empty()) return signalError(std::string("Incompatible version number on ") + what);
  const int max = data[0] >> 4, min = data[0] & 0xf;
  if (min > 3 || max < 3) return signalError(std::string("Incompatible version number on ") + what);
  return {};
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

Result<EncryptResult> SessionCipher::encrypt(const Bytes& data) {
  const KeyPair ourIdentityKey = storage_.getOurIdentity();
  std::optional<SessionRecord> record = getRecord();
  if (!record) return sessionError("No sessions");
  SessionEntry* session = record->getOpenSession();
  if (!session) return sessionError("No open session");
  if (!storage_.isTrustedIdentity(addr_.id, session->indexInfo.remoteIdentityKey))
    return untrustedIdentityError(addr_.id);

  Chain* chain = session->getChain(session->currentRatchet.ephemeralKeyPair.pubKey);
  if (!chain) return sessionError("No sending chain");
  if (chain->chainType == ChainType::Receiving) return signalError("Tried to encrypt on a receiving chain");
  WA_TRY_VOID(fillMessageKeys(*chain, chain->chainKey.counter + 1));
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

Result<SessionCipher::Decrypted> SessionCipher::decryptWithSessions(const Bytes& data,
                                                                    const std::vector<SessionEntry*>& sessions) {
  if (sessions.empty()) return sessionError("No sessions available");
  // Try each session, most recently used first; a failed attempt may still
  // have advanced that session's chains, exactly as in libsignal-node.
  for (SessionEntry* session : sessions) {
    if (Result<Bytes> plaintext = doDecryptWhisperMessage(data, session)) {
      session->indexInfo.used = nowMs();
      return Decrypted{session, *std::move(plaintext)};
    }
  }
  return sessionError("No matching sessions found for message");
}

Result<Bytes> SessionCipher::decryptWhisperMessage(const Bytes& data) {
  std::optional<SessionRecord> record = getRecord();
  if (!record) return sessionError("No session record");
  WA_TRY(result, decryptWithSessions(data, record->getSessions()));
  if (!storage_.isTrustedIdentity(addr_.id, result.session->indexInfo.remoteIdentityKey))
    return untrustedIdentityError(addr_.id);
  // Decrypting with a closed session is fine (backlog after a session reset).
  storeRecord(*record);
  return std::move(result.plaintext);
}

Result<Bytes> SessionCipher::decryptPreKeyWhisperMessage(const Bytes& data) {
  WA_TRY_VOID(checkVersion(data, "PreKeyWhisperMessage"));
  std::optional<SessionRecord> loaded = getRecord();
  proto::PreKeySignalMessage preKeyProto;
  if (!preKeyProto.ParseFromArray(data.data() + 1, static_cast<int>(data.size() - 1)))
    return signalError("Invalid PreKeyWhisperMessage");
  SessionRecord record = loaded ? std::move(*loaded) : SessionRecord();

  SessionBuilder builder(storage_, addr_);
  WA_TRY(preKeyId, builder.initIncoming(record, preKeyProto));
  WA_TRY(session, record.getSession(str(preKeyProto.basekey())));
  WA_TRY(plaintext, doDecryptWhisperMessage(str(preKeyProto.message()), session));
  storeRecord(record);
  if (preKeyId && *preKeyId) storage_.removePreKey(*preKeyId);
  return plaintext;
}

Result<Bytes> SessionCipher::doDecryptWhisperMessage(const Bytes& messageBuffer, SessionEntry* session) {
  if (!session) return signalError("session required");
  WA_TRY_VOID(checkVersion(messageBuffer, "WhisperMessage"));
  if (messageBuffer.size() < 1 + 8) return signalError("WhisperMessage too short");
  const Bytes messageProto(messageBuffer.begin() + 1, messageBuffer.end() - 8);
  proto::SignalMessage message;
  if (!message.ParseFromArray(messageProto.data(), static_cast<int>(messageProto.size())))
    return signalError("Invalid WhisperMessage");
  const Bytes ephemeralKey = str(message.ratchetkey());

  WA_TRY_VOID(maybeStepRatchet(*session, ephemeralKey, message.previouscounter()));
  Chain* chain = session->getChain(ephemeralKey);
  if (!chain) return sessionError("No receiving chain");
  if (chain->chainType == ChainType::Sending) return signalError("Tried to decrypt on a sending chain");
  WA_TRY_VOID(fillMessageKeys(*chain, message.counter()));
  auto it = chain->messageKeys.find(message.counter());
  if (it == chain->messageKeys.end())
    // Most likely already decrypted once (e.g. restart before the server got our ack).
    return messageCounterError("Key used already or never filled");
  const Bytes messageKey = it->second;
  chain->messageKeys.erase(it);

  const std::vector<Bytes> keys = deriveSecrets(messageKey, kZeroSalt, toBytes("WhisperMessageKeys"));
  const KeyPair ourIdentityKey = storage_.getOurIdentity();
  // Most likely failure point when the session does not match; not corruption.
  WA_TRY_VOID(verifyMAC(macInput(session->indexInfo.remoteIdentityKey, ourIdentityKey.pubKey, messageProto),
                        keys[1], Bytes(messageBuffer.end() - 8, messageBuffer.end()), 8));
  WA_TRY(plaintext, signal::decrypt(keys[0], str(message.ciphertext()), first16(keys[2])));
  session->pendingPreKey.reset();
  return plaintext;
}

Result<void> SessionCipher::fillMessageKeys(Chain& chain, int64_t counter) {
  if (chain.chainKey.counter >= counter) return {};
  if (counter - chain.chainKey.counter > 2000) return sessionError("Over 2000 messages into the future!");
  while (chain.chainKey.counter < counter) {
    if (!chain.chainKey.key) return sessionError("Chain closed");
    const crypto::HmacSha256 key(*chain.chainKey.key);
    static constexpr uint8_t kMessageKeySeed[] = {1}, kChainKeySeed[] = {2};
    chain.messageKeys[chain.chainKey.counter + 1] = key.mac(kMessageKeySeed);
    chain.chainKey.key = key.mac(kChainKeySeed);
    chain.chainKey.counter += 1;
  }
  return {};
}

Result<void> SessionCipher::maybeStepRatchet(SessionEntry& session, const Bytes& remoteKey, int64_t previousCounter) {
  if (session.getChain(remoteKey)) return {};
  CurrentRatchet& ratchet = session.currentRatchet;
  if (Chain* previousRatchet = session.getChain(ratchet.lastRemoteEphemeralKey)) {
    WA_TRY_VOID(fillMessageKeys(*previousRatchet, previousCounter));
    previousRatchet->chainKey.key.reset();  // close
  }
  WA_TRY_VOID(calculateRatchet(session, remoteKey, false));
  // Now swap the ephemeral key and calculate the new sending chain.
  if (Chain* prevCounter = session.getChain(ratchet.ephemeralKeyPair.pubKey)) {
    ratchet.previousCounter = prevCounter->chainKey.counter;
    session.deleteChain(ratchet.ephemeralKeyPair.pubKey);
  }
  ratchet.ephemeralKeyPair = generateKeyPair();
  WA_TRY_VOID(calculateRatchet(session, remoteKey, true));
  ratchet.lastRemoteEphemeralKey = remoteKey;
  return {};
}

Result<void> SessionCipher::calculateRatchet(SessionEntry& session, const Bytes& remoteKey, bool sending) {
  CurrentRatchet& ratchet = session.currentRatchet;
  WA_TRY(sharedSecret, calculateAgreement(remoteKey, ratchet.ephemeralKeyPair.privKey));
  const std::vector<Bytes> masterKey = deriveSecrets(sharedSecret, ratchet.rootKey, toBytes("WhisperRatchet"), 2);
  Chain chain;
  chain.chainKey = ChainKey{-1, masterKey[1]};
  chain.chainType = sending ? ChainType::Sending : ChainType::Receiving;
  session.addChain(sending ? ratchet.ephemeralKeyPair.pubKey : remoteKey, std::move(chain));
  ratchet.rootKey = masterKey[0];
  return {};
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
