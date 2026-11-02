#include "signal/repository.h"

#include <algorithm>

#include "wa_proto.h"
#include "binary/jid.h"
#include "binary/node_utils.h"
#include "common.h"
#include "crypto/curve.h"
#include "logger.h"
#include "signal/errors.h"
#include "signal/session_cipher.h"
#include "wa_error.h"

namespace wa::signal {

using binary::BinaryNode;
using binary::jidDecode;

namespace {

Bytes toBytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

// libsignal.ts extractIdentityFromPkmsg (identity change detection).
std::optional<Bytes> extractIdentityFromPkmsg(const Bytes& ciphertext) {
  if (ciphertext.size() < 2 || (ciphertext[0] & 0xf) != 3) return std::nullopt;
  proto::PreKeySignalMessage m;
  if (!m.ParseFromArray(ciphertext.data() + 1, static_cast<int>(ciphertext.size() - 1))) return std::nullopt;
  if (m.identitykey().size() != 33) return std::nullopt;
  return toBytes(m.identitykey());
}

}  // namespace

ProtocolAddress jidToSignalProtocolAddress(const std::string& jid) {
  binary::FullJid d = jidDecode(jid);
  if (d.user.empty()) throw std::runtime_error("JID decoded but user is empty: \"" + jid + "\"");
  const std::string signalUser =
      d.domainType != binary::kWhatsApp ? d.user + "_" + std::to_string(d.domainType) : d.user;
  if (d.device == 99 && d.server != "hosted" && d.server != "hosted.lid")
    throw std::runtime_error("Unexpected non-hosted device JID with device 99. This ID seems invalid. ID:" + jid);
  return ProtocolAddress(signalUser, static_cast<uint32_t>(d.device));
}

SenderKeyName jidToSignalSenderKeyName(const std::string& group, const std::string& user) {
  return SenderKeyName{group, jidToSignalProtocolAddress(user)};
}

// ------------------------------------------------------ storage adapter

// libsignal.ts signalStorage: libsignal's storage contract over the key store.
class SignalRepository::Storage : public SignalStorage, public SenderKeyStore {
 public:
  Storage(SignalRepository& repo) : repo_(repo) {}

  // PN signal address -> LID signal address when a mapping is known.
  std::string resolveLIDSignalAddress(const std::string& id) {
    auto dot = id.find('.');
    if (dot == std::string::npos) return id;
    const std::string deviceId = id.substr(0, dot);
    std::string device = id.substr(dot + 1);
    if (auto second = device.find('.'); second != std::string::npos) device = device.substr(0, second);
    std::string user = deviceId;
    int domainType = 0;
    if (auto us = deviceId.find('_'); us != std::string::npos) {
      user = deviceId.substr(0, us);
      domainType = static_cast<int>(parseInt(deviceId.substr(us + 1)).value_or(0));
    }
    if (domainType == binary::kLid || domainType == binary::kHostedLid) return id;
    const std::string pnJid = user + (device != "0" ? ":" + device : "") + "@" +
                              (domainType == binary::kHosted ? "hosted" : "s.whatsapp.net");
    if (auto lid = repo_.lidMapping_.getLIDForPN(pnJid)) return jidToSignalProtocolAddress(*lid).toString();
    return id;
  }

  // ---- SignalStorage ----
  KeyPair getOurIdentity() override {
    const auto c = repo_.creds_();
    return KeyPair{crypto::signalPubKey(c->signedIdentityKey.pub), c->signedIdentityKey.priv};
  }
  uint32_t getOurRegistrationId() override { return repo_.creds_()->registrationId; }
  bool isTrustedIdentity(const std::string&, const Bytes&) override {
    return true;  // TOFU (same as WhatsApp Web); changes are handled by saveIdentity
  }
  std::optional<SessionRecord> loadSession(const std::string& address) override {
    try {
      const std::string wire = resolveLIDSignalAddress(address);
      if (auto text = repo_.keys_.getOne(auth::KeyType::Session, wire)) return SessionRecord::deserialize(*text);
    } catch (const std::exception& e) {  // unreadable record = no session (libsignal)
      log::debug("loadSession " + address + ": " + e.what());
    }
    return std::nullopt;
  }
  void storeSession(const std::string& address, const SessionRecord& record) override {
    repo_.keys_.setOne(auth::KeyType::Session, resolveLIDSignalAddress(address), record.serialize());
  }
  std::optional<KeyPair> loadPreKey(uint32_t keyId) override {
    auto text = repo_.keys_.getOne(auth::KeyType::PreKey, std::to_string(keyId));
    if (!text) return std::nullopt;
    crypto::KeyPair kp = auth::decodeKeyPair(*text);
    return KeyPair{kp.pub, kp.priv};  // 32-byte pub, exactly as Baileys hands it over
  }
  void removePreKey(uint32_t keyId) override {
    repo_.keys_.setOne(auth::KeyType::PreKey, std::to_string(keyId), std::nullopt);
  }
  std::optional<KeyPair> loadSignedPreKey(uint32_t) override {
    const auto c = repo_.creds_();  // Baileys ignores the id: current key only
    return KeyPair{c->signedPreKey.keyPair.pub, c->signedPreKey.keyPair.priv};
  }

  // ---- identity keys (TOFU) ----
  bool saveIdentity(const std::string& id, const Bytes& identityKey) {
    const std::string wire = resolveLIDSignalAddress(id);
    auto existing = repo_.keys_.getOne(auth::KeyType::IdentityKey, wire);
    const std::string encoded = auth::encodeBuffer(identityKey);
    if (existing && auth::decodeBuffer(*existing) != identityKey) {
      // Identity changed: drop the session so it gets re-established.
      auth::KeyDataSet d;
      d[auth::KeyType::Session][wire] = std::nullopt;
      d[auth::KeyType::IdentityKey][wire] = encoded;
      repo_.keys_.set(d);
      return true;
    }
    if (!existing) {
      repo_.keys_.setOne(auth::KeyType::IdentityKey, wire, encoded);
      return true;
    }
    return false;
  }
  std::optional<Bytes> loadIdentityKey(const std::string& id) {
    auto v = repo_.keys_.getOne(auth::KeyType::IdentityKey, resolveLIDSignalAddress(id));
    if (!v) return std::nullopt;
    return auth::decodeBuffer(*v);
  }

  // ---- SenderKeyStore ----
  SenderKeyRecord loadSenderKey(const SenderKeyName& name) override {
    if (auto v = repo_.keys_.getOne(auth::KeyType::SenderKey, name.toString())) {
      Bytes json = auth::decodeBuffer(*v);  // Buffer(JSON text)
      return SenderKeyRecord::deserialize(std::string(json.begin(), json.end()));
    }
    return SenderKeyRecord();
  }
  void storeSenderKey(const SenderKeyName& name, const SenderKeyRecord& record) override {
    const std::string json = record.serialize();
    repo_.keys_.setOne(auth::KeyType::SenderKey, name.toString(), auth::encodeBuffer(Bytes(json.begin(), json.end())));
  }

 private:
  SignalRepository& repo_;
};

// ------------------------------------------------------ repository

SignalRepository::SignalRepository(CredsProvider creds, auth::TransactionalKeyStore& keys,
                                   LIDMappingStore::PnToLidFn pnToLid)
    : creds_(std::move(creds)),
      keys_(keys),
      lidMapping_(keys, std::move(pnToLid)),
      storage_(std::make_unique<Storage>(*this)) {}

SignalRepository::SignalRepository(std::function<auth::AuthCreds()> creds, auth::TransactionalKeyStore& keys,
                                   LIDMappingStore::PnToLidFn pnToLid)
    : SignalRepository([creds = std::move(creds)]() { return std::make_shared<const auth::AuthCreds>(creds()); }, keys,
                       std::move(pnToLid)) {}

SignalRepository::~SignalRepository() = default;

Bytes SignalRepository::decryptMessage(const std::string& jid, const std::string& type, const Bytes& ciphertext) {
  const ProtocolAddress addr = jidToSignalProtocolAddress(jid);
  if (type == "pkmsg") {
    if (auto identityKey = extractIdentityFromPkmsg(ciphertext)) storage_->saveIdentity(addr.toString(), *identityKey);
  }
  return keys_.transaction(
      [&]() {
        SessionCipher cipher(*storage_, addr);
        if (type == "pkmsg") return cipher.decryptPreKeyWhisperMessage(ciphertext);
        if (type == "msg") return cipher.decryptWhisperMessage(ciphertext);
        throw SignalError("Unknown message type: " + type);
      },
      jid);
}

SignalRepository::Encrypted SignalRepository::encryptMessage(const std::string& jid, const Bytes& data) {
  const ProtocolAddress addr = jidToSignalProtocolAddress(jid);
  return keys_.transaction(
      [&]() {
        EncryptResult r = SessionCipher(*storage_, addr).encrypt(data);
        return Encrypted{r.type == 3 ? "pkmsg" : "msg", std::move(r.body)};
      },
      jid);
}

std::pair<SenderKeyName, SenderKeyDistributionMessage> SignalRepository::ensureSenderKeyAndCreateSkdm(
    const std::string& group, const std::string& meId) {
  SenderKeyName name = jidToSignalSenderKeyName(group, meId);
  if (!keys_.getOne(auth::KeyType::SenderKey, name.toString())) storage_->storeSenderKey(name, SenderKeyRecord());
  SenderKeyDistributionMessage skdm = GroupSessionBuilder(*storage_).create(name);
  return {std::move(name), std::move(skdm)};
}

SignalRepository::GroupEncrypted SignalRepository::encryptGroupMessage(const std::string& group,
                                                                       const std::string& meId, const Bytes& data) {
  return keys_.transaction(
      [&]() {
        auto [name, skdm] = ensureSenderKeyAndCreateSkdm(group, meId);
        Bytes ciphertext = GroupCipher(*storage_, name).encrypt(data);
        return GroupEncrypted{std::move(ciphertext), skdm.serialize()};
      },
      group);
}

Bytes SignalRepository::decryptGroupMessage(const std::string& group, const std::string& authorJid, const Bytes& msg) {
  const SenderKeyName name = jidToSignalSenderKeyName(group, authorJid);
  return keys_.transaction([&]() { return GroupCipher(*storage_, name).decrypt(msg); }, group);
}

void SignalRepository::processSenderKeyDistributionMessage(const std::string& groupId, const std::string& authorJid,
                                                           const Bytes& skdmBytes) {
  if (groupId.empty()) throw WaError("Group ID is required for sender key distribution message");
  const SenderKeyName name = jidToSignalSenderKeyName(groupId, authorJid);
  const SenderKeyDistributionMessage skdm = SenderKeyDistributionMessage::parse(skdmBytes);
  keys_.transaction(
      [&]() {
        if (!keys_.getOne(auth::KeyType::SenderKey, name.toString())) storage_->storeSenderKey(name, SenderKeyRecord());
        GroupSessionBuilder(*storage_).process(name, skdm);
      },
      groupId);
}

Bytes SignalRepository::getSenderKeyDistributionMessage(const std::string& group, const std::string& meId) {
  return keys_.transaction([&]() { return ensureSenderKeyAndCreateSkdm(group, meId).second.serialize(); }, group);
}

bool SignalRepository::hasSenderKey(const std::string& group, const std::string& meId) {
  return keys_.getOne(auth::KeyType::SenderKey, jidToSignalSenderKeyName(group, meId).toString()).has_value();
}

void SignalRepository::injectE2ESession(const std::string& jid, const PreKeyBundle& session) {
  const ProtocolAddress addr = jidToSignalProtocolAddress(jid);
  keys_.transaction([&]() { SessionBuilder(*storage_, addr).initOutgoing(session); }, jid);
}

std::optional<SignalRepository::SessionInfo> SignalRepository::getSessionInfo(const std::string& jid) {
  std::optional<SessionRecord> record = storage_->loadSession(jidToSignalProtocolAddress(jid).toString());
  if (!record) return std::nullopt;
  SessionEntry* open = record->getOpenSession();
  if (!open || open->indexInfo.baseKey.empty() || !open->registrationId) return std::nullopt;
  return SessionInfo{open->indexInfo.baseKey, *open->registrationId};
}

SignalRepository::Validation SignalRepository::validateSession(const std::string& jid) {
  try {
    std::optional<SessionRecord> record = storage_->loadSession(jidToSignalProtocolAddress(jid).toString());
    if (!record) return {false, "no session"};
    if (!record->haveOpenSession()) return {false, "no open session"};
    return {true, ""};
  } catch (...) {
    return {false, "validation error"};
  }
}

void SignalRepository::deleteSession(const std::vector<std::string>& jids) {
  if (jids.empty()) return;
  auth::KeyDataSet updates;
  for (const std::string& jid : jids)
    updates[auth::KeyType::Session][jidToSignalProtocolAddress(jid).toString()] = std::nullopt;
  keys_.transaction([&]() { keys_.set(updates); }, "delete-" + std::to_string(jids.size()) + "-sessions");
}

SignalRepository::Migration SignalRepository::migrateSession(const std::string& fromJid, const std::string& toJid) {
  if (fromJid.empty() || (!binary::isLidUser(toJid) && !binary::isHostedLidUser(toJid))) return {};
  if (!binary::isPnUser(fromJid) && !binary::isHostedPnUser(fromJid)) return {0, 0, 1};

  const binary::FullJid from = jidDecode(fromJid);
  const std::string& user = from.user;
  auto listText = keys_.getOne(auth::KeyType::DeviceList, user);
  if (!listText) return {};
  std::vector<std::string> userDevices = auth::decodeStringArray(*listText);
  const std::string fromDevice = std::to_string(from.device);
  if (std::find(userDevices.begin(), userDevices.end(), fromDevice) == userDevices.end())
    userDevices.push_back(fromDevice);

  std::vector<std::string> sessionKeys;
  {
    std::lock_guard<std::mutex> lk(migratedMtx_);
    for (const auto& device : userDevices)
      if (!migratedSessionCache_.count(user + "." + device)) sessionKeys.push_back(user + "." + device);
  }
  std::vector<std::string> deviceJids;
  for (const auto& [sessionKey, data] : keys_.get(auth::KeyType::Session, sessionKeys)) {
    const auto dot = sessionKey.find('.');
    if (dot == std::string::npos) continue;
    const auto device = parseInt(sessionKey.substr(dot + 1));
    if (!device) continue;
    const int deviceNum = static_cast<int>(*device);
    std::string jid =
        deviceNum == 0 ? user + "@s.whatsapp.net" : user + ":" + std::to_string(deviceNum) + "@s.whatsapp.net";
    if (deviceNum == 99) jid = user + ":99@hosted";
    deviceJids.push_back(jid);
  }

  return keys_.transaction(
      [&]() {
        struct Op {
          std::string pnUser;
          int deviceId;
          std::string fromAddr, toAddr;
        };
        std::vector<Op> ops;
        for (const std::string& jid : deviceJids) {
          const std::string lidWithDevice = binary::transferDevice(jid, toJid);
          const binary::FullJid f = jidDecode(jid);
          ops.push_back({f.user, f.device, jidToSignalProtocolAddress(jid).toString(),
                         jidToSignalProtocolAddress(lidWithDevice).toString()});
        }
        std::vector<std::string> pnAddrs;
        for (const Op& op : ops) pnAddrs.push_back(op.fromAddr);
        auth::KeyValues pnSessions = keys_.get(auth::KeyType::Session, pnAddrs);

        auth::KeyDataSet updates;
        int migrated = 0;
        for (const Op& op : ops) {
          auto it = pnSessions.find(op.fromAddr);
          if (it == pnSessions.end()) continue;
          SessionRecord fromSession = SessionRecord::deserialize(it->second);
          if (fromSession.haveOpenSession()) {
            updates[auth::KeyType::Session][op.toAddr] = fromSession.serialize();
            updates[auth::KeyType::Session][op.fromAddr] = std::nullopt;
            ++migrated;
          }
        }
        if (!updates.empty()) {
          keys_.set(updates);
          std::lock_guard<std::mutex> lk(migratedMtx_);
          const auto& sessions = updates[auth::KeyType::Session];
          for (const Op& op : ops) {
            auto it = sessions.find(op.toAddr);
            if (it != sessions.end() && it->second)
              migratedSessionCache_.insert(op.pnUser + "." + std::to_string(op.deviceId));
          }
        }
        const int total = static_cast<int>(ops.size());
        return Migration{migrated, total - migrated, total};
      },
      "migrate-" + std::to_string(deviceJids.size()) + "-sessions-" + jidDecode(toJid).user);
}

void SignalRepository::close() {
  {
    std::lock_guard<std::mutex> lk(migratedMtx_);
    migratedSessionCache_.clear();
  }
  lidMapping_.close();
}

// ------------------------------------------------------ Utils/signal.ts

void parseAndInjectE2ESessions(const BinaryNode& node, SignalRepository& repository) {
  const BinaryNode* list = binary::getChild(node, "list");
  if (!list) return;
  std::vector<const BinaryNode*> users = binary::getChildren(*list, "user");
  for (const BinaryNode* u : users) orThrow(binary::assertNodeErrorFree(*u));
  auto extractKey = [](const BinaryNode* key) -> std::optional<std::pair<uint32_t, std::pair<Bytes, Bytes>>> {
    if (!key) return std::nullopt;
    return std::make_pair(static_cast<uint32_t>(binary::getChildUInt(*key, "id", 3).value_or(0)),
                          std::make_pair(crypto::signalPubKey(binary::getChildBuffer(*key, "value").value_or(Bytes{})),
                                         binary::getChildBuffer(*key, "signature").value_or(Bytes{})));
  };
  for (const BinaryNode* u : users) {
    PreKeyBundle b;
    b.registrationId = static_cast<uint32_t>(binary::getChildUInt(*u, "registration", 4).value_or(0));
    b.identityKey = crypto::signalPubKey(binary::getChildBuffer(*u, "identity").value_or(Bytes{}));
    if (auto skey = extractKey(binary::getChild(*u, "skey")))
      b.signedPreKey = {skey->first, skey->second.first, skey->second.second};
    if (auto key = extractKey(binary::getChild(*u, "key")))
      b.preKey = PreKeyBundle::OneTimePreKey{key->first, key->second.first};
    repository.injectE2ESession(binary::attrOr(*u, "jid"), b);
  }
}

std::optional<PreKeyBundle> extractE2ESessionFromRetryReceipt(const BinaryNode& receipt) {
  const BinaryNode* keys = binary::getChild(receipt, "keys");
  if (!keys) return std::nullopt;
  auto type = binary::getChildBuffer(*keys, "type");
  if (!type || type->size() != 1 || (*type)[0] != 5) return std::nullopt;
  auto identity = binary::getChildBuffer(*keys, "identity");
  const BinaryNode* skey = binary::getChild(*keys, "skey");
  if (!identity || identity->size() != 32 || !skey) return std::nullopt;
  auto registrationId = binary::getChildUInt(receipt, "registration", 4);
  if (!registrationId) return std::nullopt;
  auto signedPub = binary::getChildBuffer(*skey, "value");
  auto signedSig = binary::getChildBuffer(*skey, "signature");
  auto signedId = binary::getChildUInt(*skey, "id", 3);
  if (!signedPub || signedPub->size() != 32 || !signedSig || !signedId) return std::nullopt;

  PreKeyBundle b;
  if (const BinaryNode* preKeyNode = binary::getChild(*keys, "key")) {
    auto pub = binary::getChildBuffer(*preKeyNode, "value");
    auto id = binary::getChildUInt(*preKeyNode, "id", 3);
    if (!pub || pub->size() != 32 || !id) return std::nullopt;
    b.preKey = PreKeyBundle::OneTimePreKey{static_cast<uint32_t>(*id), crypto::signalPubKey(*pub)};
  }
  b.registrationId = static_cast<uint32_t>(*registrationId);
  b.identityKey = crypto::signalPubKey(*identity);
  b.signedPreKey = {static_cast<uint32_t>(*signedId), crypto::signalPubKey(*signedPub), *signedSig};
  return b;
}

}  // namespace wa::signal
