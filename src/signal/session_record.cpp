#include "signal/session_record.h"

#include <algorithm>
#include <chrono>
#include <stdexcept>

#include "common.h"
#include "signal/errors.h"

namespace wa::signal {
namespace {

using json::Writer;

yyjson_mut_val* b64(Writer& w, const Bytes& b) { return w.str(base64Encode(b)); }
Result<Bytes> unb64(Result<yyjson_val*> v) {
  WA_TRY(text, v.and_then(json::getString));
  return base64Decode(text);
}
// Only on values isNumber() accepted (a number cannot fail), or through WA_TRY.
Result<int64_t> num(Result<yyjson_val*> v) { return v.and_then(json::getInt); }

bool isNumber(yyjson_val* v) { return v && yyjson_is_num(v); }

}  // namespace

int64_t nowMs() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

// ---------------------------------------------------------------- SessionEntry

void SessionEntry::addChain(const Bytes& key, Chain value) {
  const std::string id = base64Encode(key);
  if (chains_.contains(id)) throw std::logic_error("Overwrite attempt");
  chains_.set(id, std::move(value));
}

Chain* SessionEntry::getChain(const Bytes& key) { return chains_.find(base64Encode(key)); }

void SessionEntry::deleteChain(const Bytes& key) {
  if (!chains_.erase(base64Encode(key))) throw std::logic_error("Not Found");
}

yyjson_mut_val* SessionEntry::serialize(Writer& w) const {
  yyjson_mut_val* data = w.object();
  if (registrationId) w.set(data, "registrationId", w.integer(*registrationId));  // undefined is dropped

  yyjson_mut_val* ratchet = w.object();
  yyjson_mut_val* eph = w.object();
  w.set(eph, "pubKey", b64(w, currentRatchet.ephemeralKeyPair.pubKey));
  w.set(eph, "privKey", b64(w, currentRatchet.ephemeralKeyPair.privKey));
  w.set(ratchet, "ephemeralKeyPair", eph);
  w.set(ratchet, "lastRemoteEphemeralKey", b64(w, currentRatchet.lastRemoteEphemeralKey));
  w.set(ratchet, "previousCounter", w.integer(currentRatchet.previousCounter));
  w.set(ratchet, "rootKey", b64(w, currentRatchet.rootKey));
  w.set(data, "currentRatchet", ratchet);

  yyjson_mut_val* ii = w.object();
  w.set(ii, "baseKey", b64(w, indexInfo.baseKey));
  w.set(ii, "baseKeyType", w.integer(static_cast<int>(indexInfo.baseKeyType)));
  w.set(ii, "closed", w.integer(indexInfo.closed));
  w.set(ii, "used", w.integer(indexInfo.used));
  w.set(ii, "created", w.integer(indexInfo.created));
  w.set(ii, "remoteIdentityKey", b64(w, indexInfo.remoteIdentityKey));
  w.set(data, "indexInfo", ii);

  yyjson_mut_val* chains = w.object();
  for (const std::string& id : chains_.keys()) {
    const Chain& c = *chains_.find(id);
    yyjson_mut_val* chainKey = w.object();
    w.set(chainKey, "counter", w.integer(c.chainKey.counter));
    if (c.chainKey.key) w.set(chainKey, "key", b64(w, *c.chainKey.key));
    yyjson_mut_val* messageKeys = w.object();
    for (const auto& [idx, key] : c.messageKeys) w.set(messageKeys, std::to_string(idx), b64(w, key));
    yyjson_mut_val* chain = w.object();
    w.set(chain, "chainKey", chainKey);
    w.set(chain, "chainType", w.integer(static_cast<int>(c.chainType)));
    w.set(chain, "messageKeys", messageKeys);
    w.set(chains, id, chain);
  }
  w.set(data, "_chains", chains);

  if (pendingPreKey) {
    yyjson_mut_val* p = w.object();
    w.set(p, "signedKeyId", w.integer(pendingPreKey->signedKeyId));
    w.set(p, "baseKey", b64(w, pendingPreKey->baseKey));
    if (pendingPreKey->preKeyId) w.set(p, "preKeyId", w.integer(*pendingPreKey->preKeyId));
    w.set(data, "pendingPreKey", p);
  }
  return data;
}

Result<SessionEntry> SessionEntry::deserialize(yyjson_val* data) {
  using json::get;
  using json::require;
  SessionEntry obj;
  if (yyjson_val* v = get(data, "registrationId"); isNumber(v)) obj.registrationId = static_cast<uint32_t>(*num(v));

  WA_TRY(r, require(data, "currentRatchet"));
  WA_TRY(eph, require(r, "ephemeralKeyPair"));
  WA_TRY(ephPub, unb64(require(eph, "pubKey")));
  WA_TRY(ephPriv, unb64(require(eph, "privKey")));
  WA_TRY(lastRemote, unb64(require(r, "lastRemoteEphemeralKey")));
  WA_TRY(previousCounter, num(require(r, "previousCounter")));
  WA_TRY(rootKey, unb64(require(r, "rootKey")));
  // Key sizes the ratchet relies on (deriveSecrets, calculateAgreement treat others as our bug).
  if (ephPriv.size() != 32 || rootKey.size() != 32) return fail("bad key size in session record", 400, "signal");
  obj.currentRatchet.ephemeralKeyPair = KeyPair{std::move(ephPub), std::move(ephPriv)};
  obj.currentRatchet.lastRemoteEphemeralKey = std::move(lastRemote);
  obj.currentRatchet.previousCounter = previousCounter;
  obj.currentRatchet.rootKey = std::move(rootKey);

  WA_TRY(ii, require(data, "indexInfo"));
  WA_TRY(baseKey, unb64(require(ii, "baseKey")));
  WA_TRY(baseKeyType, num(require(ii, "baseKeyType")));
  WA_TRY(closed, num(require(ii, "closed")));
  WA_TRY(remoteIdentityKey, unb64(require(ii, "remoteIdentityKey")));
  obj.indexInfo.baseKey = std::move(baseKey);
  obj.indexInfo.baseKeyType = static_cast<BaseKeyType>(baseKeyType);
  obj.indexInfo.closed = closed;
  if (yyjson_val* v = get(ii, "used"); isNumber(v)) obj.indexInfo.used = *num(v);
  if (yyjson_val* v = get(ii, "created"); isNumber(v)) obj.indexInfo.created = *num(v);
  obj.indexInfo.remoteIdentityKey = std::move(remoteIdentityKey);

  WA_TRY(chains, require(data, "_chains"));
  WA_TRY_VOID(json::forEachMember(chains, [&](std::string_view id, yyjson_val* c) -> Result<void> {
    Chain chain;
    WA_TRY(ck, require(c, "chainKey"));
    WA_TRY(counter, num(require(ck, "counter")));
    chain.chainKey.counter = counter;
    if (yyjson_val* k = get(ck, "key"); k && yyjson_is_str(k)) {
      WA_TRY(key, unb64(k));
      chain.chainKey.key = std::move(key);
    }
    WA_TRY(chainType, num(require(c, "chainType")));
    chain.chainType = static_cast<ChainType>(chainType);
    WA_TRY(messageKeys, require(c, "messageKeys"));
    WA_TRY_VOID(json::forEachMember(messageKeys, [&](std::string_view idx, yyjson_val* key) -> Result<void> {
      const auto index = parseInt(idx);
      if (!index) return fail("bad message key index: " + std::string(idx), 400);
      WA_TRY(messageKey, unb64(key));
      chain.messageKeys[*index] = std::move(messageKey);
      return {};
    }));
    obj.chains_.set(std::string(id), std::move(chain));
    return {};
  }));

  if (yyjson_val* p = get(data, "pendingPreKey"); p && yyjson_is_obj(p)) {
    PendingPreKey pk;
    WA_TRY(signedKeyId, num(require(p, "signedKeyId")));
    WA_TRY(pendingBaseKey, unb64(require(p, "baseKey")));
    pk.signedKeyId = static_cast<uint32_t>(signedKeyId);
    pk.baseKey = std::move(pendingBaseKey);
    if (yyjson_val* v = get(p, "preKeyId"); isNumber(v)) pk.preKeyId = static_cast<uint32_t>(*num(v));
    obj.pendingPreKey = std::move(pk);
  }
  return obj;
}

// --------------------------------------------------------------- SessionRecord

Result<SessionRecord> SessionRecord::deserialize(std::string_view text) {
  WA_TRY(doc, json::Doc::parse(text));
  return deserialize(doc.root());
}

Result<SessionRecord> SessionRecord::deserialize(yyjson_val* data) {
  yyjson_val* version = json::get(data, "version");
  const bool isV1 = version && yyjson_is_str(version) && json::getString(version) == kSessionRecordVersion;
  // The only migration (-> v1) runs for version-less records: sessions without
  // a registrationId inherit the record-level one.
  std::optional<uint32_t> legacyRegistrationId;
  if (!isV1) {
    if (version) return signalError("Error migrating SessionRecord");
    if (yyjson_val* v = json::get(data, "registrationId"); isNumber(v) && *num(v) != 0)
      legacyRegistrationId = static_cast<uint32_t>(*num(v));
  }
  SessionRecord obj;
  WA_TRY_VOID(json::forEachMember(json::get(data, "_sessions"), [&](std::string_view key, yyjson_val* entry) -> Result<void> {
    WA_TRY(s, SessionEntry::deserialize(entry));
    if (legacyRegistrationId && (!s.registrationId || *s.registrationId == 0)) s.registrationId = legacyRegistrationId;
    obj.sessions_.set(std::string(key), std::move(s));
    return {};
  }));
  return obj;
}

yyjson_mut_val* SessionRecord::serialize(Writer& w) const {
  yyjson_mut_val* sessions = w.object();
  for (const std::string& key : sessions_.keys()) w.set(sessions, key, sessions_.find(key)->serialize(w));
  yyjson_mut_val* out = w.object();
  w.set(out, "_sessions", sessions);
  w.set(out, "version", w.str(kSessionRecordVersion));
  return out;
}

std::string SessionRecord::serialize() const {
  Writer w;
  return w.write(serialize(w));
}

bool SessionRecord::haveOpenSession() {
  SessionEntry* open = getOpenSession();
  return open && open->registrationId.has_value();
}

Result<SessionEntry*> SessionRecord::getSession(const Bytes& key) {
  SessionEntry* session = sessions_.find(base64Encode(key));
  if (session && session->indexInfo.baseKeyType == BaseKeyType::Ours)
    return signalError("Tried to lookup a session using our basekey");
  return session;
}

SessionEntry* SessionRecord::getOpenSession() {
  for (const std::string& key : sessions_.keys()) {
    SessionEntry* s = sessions_.find(key);
    if (!isClosed(*s)) return s;
  }
  return nullptr;
}

void SessionRecord::setSession(SessionEntry session) {
  const std::string key = base64Encode(session.indexInfo.baseKey);
  sessions_.set(key, std::move(session));
}

std::vector<SessionEntry*> SessionRecord::getSessions() {
  std::vector<SessionEntry*> out;
  for (const std::string& key : sessions_.keys()) out.push_back(sessions_.find(key));
  // Array.prototype.sort is stable: equal `used` keeps insertion order.
  std::stable_sort(out.begin(), out.end(),
                   [](const SessionEntry* a, const SessionEntry* b) { return a->indexInfo.used > b->indexInfo.used; });
  return out;
}

void SessionRecord::closeSession(SessionEntry& session) {
  if (isClosed(session)) return;  // "Session already closed"
  session.indexInfo.closed = nowMs();
}

void SessionRecord::openSession(SessionEntry& session) { session.indexInfo.closed = -1; }

void SessionRecord::removeOldSessions() {
  while (sessions_.size() > kClosedSessionsMax) {
    std::optional<std::string> oldestKey;
    const SessionEntry* oldest = nullptr;
    for (const std::string& key : sessions_.keys()) {
      const SessionEntry* s = sessions_.find(key);
      if (s->indexInfo.closed != -1 && (!oldest || s->indexInfo.closed < oldest->indexInfo.closed)) {
        oldestKey = key;
        oldest = s;
      }
    }
    if (!oldestKey) throw std::logic_error("Corrupt sessions object");
    sessions_.erase(*oldestKey);
  }
}

}  // namespace wa::signal
