#include "signal/session_builder.h"

#include <stdexcept>

#include "signal/errors.h"

namespace wa::signal {
namespace {
Bytes str(const std::string& s) { return Bytes(s.begin(), s.end()); }
}  // namespace

Result<void> SessionBuilder::initOutgoing(const PreKeyBundle& device) {
  const std::string fqAddr = addr_.toString();
  if (!storage_.isTrustedIdentity(addr_.id, device.identityKey)) return untrustedIdentityError(addr_.id);
  if (!verifySignature(device.identityKey, device.signedPreKey.publicKey, device.signedPreKey.signature))
    return signalError("Signature verification failed for signed prekey");

  KeyPair baseKey = generateKeyPair();
  std::optional<Bytes> devicePreKey;
  if (device.preKey) devicePreKey = device.preKey->publicKey;
  WA_TRY(session, initSession(true, baseKey, std::nullopt, device.identityKey, devicePreKey,
                              device.signedPreKey.publicKey, device.registrationId));
  PendingPreKey pending;
  pending.signedKeyId = device.signedPreKey.keyId;
  pending.baseKey = baseKey.pubKey;
  if (device.preKey) pending.preKeyId = device.preKey->keyId;
  session.pendingPreKey = std::move(pending);

  std::optional<SessionRecord> loaded = storage_.loadSession(fqAddr);
  SessionRecord record = loaded ? std::move(*loaded) : SessionRecord();
  if (SessionEntry* open = record.getOpenSession()) record.closeSession(*open);
  record.setSession(std::move(session));
  storage_.storeSession(fqAddr, record);
  return {};
}

Result<std::optional<uint32_t>> SessionBuilder::initIncoming(SessionRecord& record,
                                                             const proto::PreKeySignalMessage& message) {
  const std::string fqAddr = addr_.toString();
  const Bytes identityKey = str(message.identitykey());
  const Bytes baseKey = str(message.basekey());
  if (!storage_.isTrustedIdentity(fqAddr, identityKey)) return untrustedIdentityError(addr_.id);
  WA_TRY(existing, record.getSession(baseKey));
  if (existing) return std::nullopt;  // we just haven't replied yet

  // protobufjs decodes absent uint32 fields as 0, which JS treats as "none".
  std::optional<KeyPair> preKeyPair = storage_.loadPreKey(message.prekeyid());
  if (message.prekeyid() && !preKeyPair) return preKeyError("Invalid PreKey ID");
  std::optional<KeyPair> signedPreKeyPair = storage_.loadSignedPreKey(message.signedprekeyid());
  if (!signedPreKeyPair) return preKeyError("Missing SignedPreKey");

  WA_TRY(session,
         initSession(false, preKeyPair, signedPreKeyPair, identityKey, baseKey, std::nullopt, message.registrationid()));
  if (SessionEntry* open = record.getOpenSession()) record.closeSession(*open);
  record.setSession(std::move(session));
  return message.prekeyid();
}

Result<SessionEntry> SessionBuilder::initSession(bool isInitiator, const std::optional<KeyPair>& ourEphemeralKey,
                                         std::optional<KeyPair> ourSignedKey, const Bytes& theirIdentityPubKey,
                                         const std::optional<Bytes>& theirEphemeralPubKey,
                                         std::optional<Bytes> theirSignedPubKey,
                                         std::optional<uint32_t> registrationId) {
  if (isInitiator) {
    if (ourSignedKey) throw std::logic_error("Invalid call to initSession");
    ourSignedKey = ourEphemeralKey;
  } else {
    if (theirSignedPubKey) throw std::logic_error("Invalid call to initSession");
    theirSignedPubKey = theirEphemeralPubKey;
  }
  const bool withEphemeral = ourEphemeralKey && theirEphemeralPubKey;
  Bytes sharedSecret(32 * (withEphemeral ? 5 : 4), 0);
  std::fill(sharedSecret.begin(), sharedSecret.begin() + 32, 0xff);

  const KeyPair ourIdentityKey = storage_.getOurIdentity();
  WA_TRY(a1, calculateAgreement(*theirSignedPubKey, ourIdentityKey.privKey));
  WA_TRY(a2, calculateAgreement(theirIdentityPubKey, ourSignedKey->privKey));
  WA_TRY(a3, calculateAgreement(*theirSignedPubKey, ourSignedKey->privKey));
  std::copy(a1.begin(), a1.end(), sharedSecret.begin() + (isInitiator ? 32 : 64));
  std::copy(a2.begin(), a2.end(), sharedSecret.begin() + (isInitiator ? 64 : 32));
  std::copy(a3.begin(), a3.end(), sharedSecret.begin() + 96);
  if (withEphemeral) {
    WA_TRY(a4, calculateAgreement(*theirEphemeralPubKey, ourEphemeralKey->privKey));
    std::copy(a4.begin(), a4.end(), sharedSecret.begin() + 128);
  }
  const std::vector<Bytes> masterKey = deriveSecrets(sharedSecret, Bytes(32, 0), toBytes("WhisperText"));

  SessionEntry session = SessionRecord::createEntry();
  session.registrationId = registrationId;
  session.currentRatchet.rootKey = masterKey[0];
  session.currentRatchet.ephemeralKeyPair = isInitiator ? generateKeyPair() : *ourSignedKey;
  session.currentRatchet.lastRemoteEphemeralKey = *theirSignedPubKey;
  session.currentRatchet.previousCounter = 0;
  const int64_t now = nowMs();
  session.indexInfo.created = now;
  session.indexInfo.used = now;
  session.indexInfo.remoteIdentityKey = theirIdentityPubKey;
  session.indexInfo.baseKey = isInitiator ? ourEphemeralKey->pubKey : *theirEphemeralPubKey;
  session.indexInfo.baseKeyType = isInitiator ? BaseKeyType::Ours : BaseKeyType::Theirs;
  session.indexInfo.closed = -1;
  // The initiator sets its first sending chain now; the responder derives it
  // on its first ratchet step with the remote's ephemeral key.
  if (isInitiator) WA_TRY_VOID(calculateSendingRatchet(session, *theirSignedPubKey));
  return session;
}

Result<void> SessionBuilder::calculateSendingRatchet(SessionEntry& session, const Bytes& remoteKey) {
  CurrentRatchet& ratchet = session.currentRatchet;
  WA_TRY(sharedSecret, calculateAgreement(remoteKey, ratchet.ephemeralKeyPair.privKey));
  const std::vector<Bytes> masterKey = deriveSecrets(sharedSecret, ratchet.rootKey, toBytes("WhisperRatchet"));
  Chain chain;
  chain.chainKey = ChainKey{-1, masterKey[1]};
  chain.chainType = ChainType::Sending;
  session.addChain(ratchet.ephemeralKeyPair.pubKey, std::move(chain));
  ratchet.rootKey = masterKey[0];
  return {};
}

}  // namespace wa::signal
