#pragma once
// In-memory Signal + sender-key store for tests. Like Baileys, it keeps
// records as JSON text, so every load/store round-trips the serializers.
#include <fstream>
#include <map>
#include <sstream>

#include "signal/group/group_cipher.h"
#include "signal/keyhelper.h"
#include "signal/session_builder.h"
#include "signal/session_cipher.h"
#include "signal/storage.h"

namespace wa::signal::test {

class MemoryStore : public SignalStorage, public SenderKeyStore {
 public:
  KeyPair identity;
  uint32_t registrationId = 0;
  std::map<uint32_t, KeyPair> preKeys, signedPreKeys;
  std::map<std::string, std::string> sessions, senderKeys;
  SignedPreKey signedPreKey{};
  PreKey preKey{};

  static MemoryStore fresh() {
    MemoryStore s;
    s.identity = generateIdentityKeyPair();
    s.registrationId = generateRegistrationId();
    s.signedPreKey = generateSignedPreKey(s.identity, 1);
    s.preKey = generatePreKey(31);
    s.signedPreKeys[1] = s.signedPreKey.keyPair;
    s.preKeys[31] = s.preKey.keyPair;
    return s;
  }

  PreKeyBundle bundle(bool withPreKey = true) const {
    PreKeyBundle b;
    b.registrationId = registrationId;
    b.identityKey = identity.pubKey;
    b.signedPreKey = {signedPreKey.keyId, signedPreKey.keyPair.pubKey, signedPreKey.signature};
    if (withPreKey) b.preKey = PreKeyBundle::OneTimePreKey{preKey.keyId, preKey.keyPair.pubKey};
    return b;
  }

  KeyPair getOurIdentity() override { return identity; }
  uint32_t getOurRegistrationId() override { return registrationId; }
  bool isTrustedIdentity(const std::string&, const Bytes&) override { return true; }
  std::optional<SessionRecord> loadSession(const std::string& a) override {
    auto it = sessions.find(a);
    if (it == sessions.end()) return std::nullopt;
    return SessionRecord::deserialize(it->second).value();
  }
  void storeSession(const std::string& a, const SessionRecord& r) override { sessions[a] = r.serialize(); }
  std::optional<KeyPair> loadPreKey(uint32_t id) override {
    auto it = preKeys.find(id);
    return it == preKeys.end() ? std::nullopt : std::optional<KeyPair>(it->second);
  }
  void removePreKey(uint32_t id) override { preKeys.erase(id); }
  std::optional<KeyPair> loadSignedPreKey(uint32_t id) override {
    auto it = signedPreKeys.find(id);
    return it == signedPreKeys.end() ? std::nullopt : std::optional<KeyPair>(it->second);
  }
  Result<SenderKeyRecord> loadSenderKey(const SenderKeyName& n) override {
    auto it = senderKeys.find(n.serialize());
    return it == senderKeys.end() ? SenderKeyRecord() : SenderKeyRecord::deserialize(it->second);
  }
  void storeSenderKey(const SenderKeyName& n, const SenderKeyRecord& r) override {
    senderKeys[n.serialize()] = r.serialize();
  }
};

inline Bytes b(std::string_view s) { return Bytes(s.begin(), s.end()); }

inline std::string readFile(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

}  // namespace wa::signal::test
