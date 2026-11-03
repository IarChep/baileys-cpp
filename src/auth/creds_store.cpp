#include "wa_proto.h"
#include "auth/creds.h"
#include "auth/keys.h"
#include "json.h"

namespace wa::auth {
namespace {

using json::Writer;

yyjson_mut_val* keyPairJson(Writer& w, const crypto::KeyPair& kp) {
  yyjson_mut_val* o = w.object();
  w.set(o, "private", w.buffer(kp.priv));
  w.set(o, "public", w.buffer(kp.pub));
  return o;
}

Result<crypto::KeyPair> keyPairFrom(Result<yyjson_val*> j) {
  WA_TRY(o, std::move(j));
  WA_TRY(priv, json::require(o, "private").and_then(json::getBuffer));
  WA_TRY(pub, json::require(o, "public").and_then(json::getBuffer));
  return crypto::KeyPair{std::move(priv), std::move(pub)};
}

Result<std::optional<std::string>> optString(yyjson_val* obj, const char* key) {
  yyjson_val* v = json::get(obj, key);
  if (json::isNullish(v)) return std::nullopt;
  return json::getString(v);
}

Result<std::optional<int64_t>> optInt(yyjson_val* obj, const char* key) {
  yyjson_val* v = json::get(obj, key);
  if (json::isNullish(v)) return std::nullopt;
  return json::getInt(v);
}

Result<uint32_t> u32(Result<yyjson_val*> v) {
  return v.and_then(json::getInt).transform([](int64_t n) { return static_cast<uint32_t>(n); });
}

std::string bin(const Bytes& b) { return std::string(b.begin(), b.end()); }
Bytes bytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

// `account` is a protobufjs ADVSignedDeviceIdentity; JSON.stringify runs its
// toJSON() first, so Baileys stores the bytes fields as base64 strings.
yyjson_mut_val* accountJson(Writer& w, const Bytes& serialized) {
  proto::ADVSignedDeviceIdentity a;
  if (!a.ParseFromArray(serialized.data(), static_cast<int>(serialized.size()))) return w.null();
  yyjson_mut_val* o = w.object();
  auto b64 = [&](const std::string& s) { return w.str(base64Encode(bytes(s))); };
  if (a.has_details()) w.set(o, "details", b64(a.details()));
  if (a.has_accountsignaturekey()) w.set(o, "accountSignatureKey", b64(a.accountsignaturekey()));
  if (a.has_accountsignature()) w.set(o, "accountSignature", b64(a.accountsignature()));
  if (a.has_devicesignature()) w.set(o, "deviceSignature", b64(a.devicesignature()));
  return o;
}

Result<Bytes> accountFrom(yyjson_val* v) {
  if (yyjson_is_str(v)) return json::getString(v).transform(base64Decode);  // M1 format
  proto::ADVSignedDeviceIdentity a;
  const auto field = [&](const char* key, void (proto::ADVSignedDeviceIdentity::*set)(const std::string&)) -> Result<void> {
    yyjson_val* f = json::get(v, key);
    if (json::isNullish(f)) return {};
    WA_TRY(b, json::getBuffer(f));
    (a.*set)(bin(b));
    return {};
  };
  WA_TRY_VOID(field("details", &proto::ADVSignedDeviceIdentity::set_details));
  WA_TRY_VOID(field("accountSignatureKey", &proto::ADVSignedDeviceIdentity::set_accountsignaturekey));
  WA_TRY_VOID(field("accountSignature", &proto::ADVSignedDeviceIdentity::set_accountsignature));
  WA_TRY_VOID(field("deviceSignature", &proto::ADVSignedDeviceIdentity::set_devicesignature));
  return bytes(a.SerializeAsString());
}

}  // namespace

Result<std::string> credsToJson(const AuthCreds& c) {
  Writer w;
  yyjson_mut_val* j = w.object();
  w.set(j, "noiseKey", keyPairJson(w, c.noiseKey));
  w.set(j, "pairingEphemeralKeyPair", keyPairJson(w, c.pairingEphemeralKeyPair));
  w.set(j, "signedIdentityKey", keyPairJson(w, c.signedIdentityKey));
  yyjson_mut_val* spk = w.object();
  w.set(spk, "keyPair", keyPairJson(w, c.signedPreKey.keyPair));
  w.set(spk, "signature", w.buffer(c.signedPreKey.signature));
  w.set(spk, "keyId", w.integer(c.signedPreKey.keyId));
  if (c.signedPreKey.timestampS) w.set(spk, "timestampS", w.integer(*c.signedPreKey.timestampS));
  w.set(j, "signedPreKey", spk);
  w.set(j, "registrationId", w.integer(c.registrationId));
  w.set(j, "advSecretKey", w.str(c.advSecretKey));
  WA_TRY(processed, w.raw(c.processedHistoryMessagesJson));
  w.set(j, "processedHistoryMessages", processed);
  w.set(j, "nextPreKeyId", w.integer(c.nextPreKeyId));
  w.set(j, "firstUnuploadedPreKeyId", w.integer(c.firstUnuploadedPreKeyId));
  w.set(j, "accountSyncCounter", w.integer(c.accountSyncCounter));
  yyjson_mut_val* settings = w.object();
  w.set(settings, "unarchiveChats", w.boolean(c.accountSettings.unarchiveChats));
  if (c.accountSettings.defaultDisappearingModeJson) {
    WA_TRY(mode, w.raw(*c.accountSettings.defaultDisappearingModeJson));
    w.set(settings, "defaultDisappearingMode", mode);
  }
  w.set(j, "accountSettings", settings);
  w.set(j, "registered", w.boolean(c.registered));
  if (c.pairingCode) w.set(j, "pairingCode", w.str(*c.pairingCode));
  if (c.lastPropHash) w.set(j, "lastPropHash", w.str(*c.lastPropHash));
  if (c.routingInfo) w.set(j, "routingInfo", w.buffer(*c.routingInfo));
  if (c.additionalDataJson) {
    WA_TRY(additional, w.raw(*c.additionalDataJson));
    w.set(j, "additionalData", additional);
  }

  if (c.me) {
    yyjson_mut_val* m = w.object();
    w.set(m, "id", w.str(c.me->id));
    if (c.me->lid) w.set(m, "lid", w.str(*c.me->lid));
    if (c.me->name) w.set(m, "name", w.str(*c.me->name));
    if (c.me->notify) w.set(m, "notify", w.str(*c.me->notify));
    if (c.me->verifiedName) w.set(m, "verifiedName", w.str(*c.me->verifiedName));
    w.set(j, "me", m);
  }
  if (c.account) w.set(j, "account", accountJson(w, *c.account));
  if (!c.signalIdentities.empty()) {
    yyjson_mut_val* ids = w.array();
    for (const auto& si : c.signalIdentities) {
      yyjson_mut_val* ident = w.object();
      w.set(ident, "name", w.str(si.name));
      w.set(ident, "deviceId", w.integer(si.deviceId));
      yyjson_mut_val* o = w.object();
      w.set(o, "identifier", ident);
      w.set(o, "identifierKey", w.buffer(si.identifierKey));
      w.push(ids, o);
    }
    w.set(j, "signalIdentities", ids);
  }
  if (c.myAppStateKeyId) w.set(j, "myAppStateKeyId", w.str(*c.myAppStateKeyId));
  if (c.lastAccountSyncTimestamp) w.set(j, "lastAccountSyncTimestamp", w.integer(*c.lastAccountSyncTimestamp));
  if (c.platform) w.set(j, "platform", w.str(*c.platform));
  return w.write(j);
}

Result<AuthCreds> credsFromJson(std::string_view text) {
  WA_TRY(doc, json::Doc::parse(text));
  yyjson_val* j = doc.root();
  AuthCreds c;
  WA_TRY(noiseKey, keyPairFrom(json::require(j, "noiseKey")));
  c.noiseKey = std::move(noiseKey);
  if (auto* v = json::get(j, "pairingEphemeralKeyPair"); !json::isNullish(v)) {
    WA_TRY(pairing, keyPairFrom(v));
    c.pairingEphemeralKeyPair = std::move(pairing);
  } else {
    c.pairingEphemeralKeyPair = crypto::generateKeyPair();
  }
  WA_TRY(identity, keyPairFrom(json::require(j, "signedIdentityKey")));
  c.signedIdentityKey = std::move(identity);
  WA_TRY(spk, json::require(j, "signedPreKey"));
  WA_TRY(spkId, u32(json::require(spk, "keyId")));
  WA_TRY(spkPair, keyPairFrom(json::require(spk, "keyPair")));
  WA_TRY(spkSignature, json::require(spk, "signature").and_then(json::getBuffer));
  WA_TRY(spkTimestamp, optInt(spk, "timestampS"));
  c.signedPreKey.keyId = spkId;
  c.signedPreKey.keyPair = std::move(spkPair);
  c.signedPreKey.signature = std::move(spkSignature);
  c.signedPreKey.timestampS = spkTimestamp;
  WA_TRY(registrationId, u32(json::require(j, "registrationId")));
  c.registrationId = registrationId;
  WA_TRY(advSecretKey, json::require(j, "advSecretKey").and_then(json::getString));
  c.advSecretKey = std::move(advSecretKey);
  if (auto* v = json::get(j, "processedHistoryMessages"); v && yyjson_is_arr(v))
    c.processedHistoryMessagesJson = json::toText(v);
  WA_TRY(nextPreKeyId, optInt(j, "nextPreKeyId"));
  WA_TRY(firstUnuploaded, optInt(j, "firstUnuploadedPreKeyId"));
  WA_TRY(accountSyncCounter, optInt(j, "accountSyncCounter"));
  if (nextPreKeyId) c.nextPreKeyId = static_cast<uint32_t>(*nextPreKeyId);
  if (firstUnuploaded) c.firstUnuploadedPreKeyId = static_cast<uint32_t>(*firstUnuploaded);
  if (accountSyncCounter) c.accountSyncCounter = static_cast<uint32_t>(*accountSyncCounter);
  if (auto* s = json::get(j, "accountSettings"); s && yyjson_is_obj(s)) {
    if (auto* v = json::get(s, "unarchiveChats"); v && yyjson_is_bool(v)) c.accountSettings.unarchiveChats = yyjson_get_bool(v);
    if (auto* v = json::get(s, "defaultDisappearingMode"); !json::isNullish(v))
      c.accountSettings.defaultDisappearingModeJson = json::toText(v);
  }
  if (auto* v = json::get(j, "registered"); v && yyjson_is_bool(v)) c.registered = yyjson_get_bool(v);
  WA_TRY(pairingCode, optString(j, "pairingCode"));
  WA_TRY(lastPropHash, optString(j, "lastPropHash"));
  c.pairingCode = std::move(pairingCode);
  c.lastPropHash = std::move(lastPropHash);
  if (auto* v = json::get(j, "routingInfo"); !json::isNullish(v)) {
    WA_TRY(routingInfo, json::getBuffer(v));
    c.routingInfo = std::move(routingInfo);
  }
  if (auto* v = json::get(j, "additionalData"); !json::isNullish(v)) c.additionalDataJson = json::toText(v);

  if (auto* m = json::get(j, "me"); !json::isNullish(m)) {
    Me me;
    WA_TRY(id, json::require(m, "id").and_then(json::getString));
    WA_TRY(lid, optString(m, "lid"));
    WA_TRY(name, optString(m, "name"));
    WA_TRY(notify, optString(m, "notify"));
    WA_TRY(verifiedName, optString(m, "verifiedName"));
    me.id = std::move(id);
    me.lid = std::move(lid);
    me.name = std::move(name);
    me.notify = std::move(notify);
    me.verifiedName = std::move(verifiedName);
    c.me = std::move(me);
  }
  if (auto* v = json::get(j, "account"); !json::isNullish(v)) {
    WA_TRY(account, accountFrom(v));
    c.account = std::move(account);
  }
  WA_TRY_VOID(json::forEachElement(json::get(j, "signalIdentities"), [&](yyjson_val* si) -> Result<void> {
    SignalIdentity id;
    WA_TRY(ident, json::require(si, "identifier"));
    if (yyjson_is_str(ident)) {
      WA_TRY(name, json::getString(ident));  // M1 format
      id.name = std::move(name);
    } else {
      WA_TRY(name, json::require(ident, "name").and_then(json::getString));
      WA_TRY(deviceId, optInt(ident, "deviceId"));
      id.name = std::move(name);
      if (deviceId) id.deviceId = static_cast<uint32_t>(*deviceId);
    }
    WA_TRY(identifierKey, json::require(si, "identifierKey").and_then(json::getBuffer));
    id.identifierKey = std::move(identifierKey);
    c.signalIdentities.push_back(std::move(id));
    return {};
  }));
  WA_TRY(myAppStateKeyId, optString(j, "myAppStateKeyId"));
  WA_TRY(lastAccountSync, optInt(j, "lastAccountSyncTimestamp"));
  WA_TRY(platform, optString(j, "platform"));
  c.myAppStateKeyId = std::move(myAppStateKeyId);
  c.lastAccountSyncTimestamp = lastAccountSync;
  c.platform = std::move(platform);
  return c;
}

Result<std::optional<AuthCreds>> loadCreds(const std::string& path) {
  auto text = readFile(path);
  if (!text) return std::nullopt;
  return credsFromJson(*text);  // present but corrupt: an error
}

Result<void> saveCreds(const std::string& path, const AuthCreds& creds) {
  WA_TRY(text, credsToJson(creds));
  return writeFileAtomic(path, text);
}

}  // namespace wa::auth
