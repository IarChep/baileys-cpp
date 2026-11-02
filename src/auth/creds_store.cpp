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

crypto::KeyPair keyPairFrom(yyjson_val* j) {
  return {orThrow(json::getBuffer(orThrow(json::require(j, "private")))), orThrow(json::getBuffer(orThrow(json::require(j, "public"))))};
}

std::optional<std::string> optString(yyjson_val* obj, const char* key) {
  yyjson_val* v = json::get(obj, key);
  if (json::isNullish(v)) return std::nullopt;
  return orThrow(json::getString(v));
}

std::optional<int64_t> optInt(yyjson_val* obj, const char* key) {
  yyjson_val* v = json::get(obj, key);
  if (json::isNullish(v)) return std::nullopt;
  return orThrow(json::getInt(v));
}

uint32_t u32(yyjson_val* v) { return static_cast<uint32_t>(orThrow(json::getInt(v))); }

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

Bytes accountFrom(yyjson_val* v) {
  if (yyjson_is_str(v)) return base64Decode(orThrow(json::getString(v)));  // M1 format
  proto::ADVSignedDeviceIdentity a;
  if (auto* f = json::get(v, "details"); !json::isNullish(f)) a.set_details(bin(orThrow(json::getBuffer(f))));
  if (auto* f = json::get(v, "accountSignatureKey"); !json::isNullish(f))
    a.set_accountsignaturekey(bin(orThrow(json::getBuffer(f))));
  if (auto* f = json::get(v, "accountSignature"); !json::isNullish(f)) a.set_accountsignature(bin(orThrow(json::getBuffer(f))));
  if (auto* f = json::get(v, "deviceSignature"); !json::isNullish(f)) a.set_devicesignature(bin(orThrow(json::getBuffer(f))));
  return bytes(a.SerializeAsString());
}

}  // namespace

std::string credsToJson(const AuthCreds& c) {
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
  w.set(j, "processedHistoryMessages", orThrow(w.raw(c.processedHistoryMessagesJson)));
  w.set(j, "nextPreKeyId", w.integer(c.nextPreKeyId));
  w.set(j, "firstUnuploadedPreKeyId", w.integer(c.firstUnuploadedPreKeyId));
  w.set(j, "accountSyncCounter", w.integer(c.accountSyncCounter));
  yyjson_mut_val* settings = w.object();
  w.set(settings, "unarchiveChats", w.boolean(c.accountSettings.unarchiveChats));
  if (c.accountSettings.defaultDisappearingModeJson)
    w.set(settings, "defaultDisappearingMode", orThrow(w.raw(*c.accountSettings.defaultDisappearingModeJson)));
  w.set(j, "accountSettings", settings);
  w.set(j, "registered", w.boolean(c.registered));
  if (c.pairingCode) w.set(j, "pairingCode", w.str(*c.pairingCode));
  if (c.lastPropHash) w.set(j, "lastPropHash", w.str(*c.lastPropHash));
  if (c.routingInfo) w.set(j, "routingInfo", w.buffer(*c.routingInfo));
  if (c.additionalDataJson) w.set(j, "additionalData", orThrow(w.raw(*c.additionalDataJson)));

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

AuthCreds credsFromJson(std::string_view text) {
  json::Doc doc = orThrow(json::Doc::parse(text));
  yyjson_val* j = doc.root();
  AuthCreds c;
  c.noiseKey = keyPairFrom(orThrow(json::require(j, "noiseKey")));
  if (auto* v = json::get(j, "pairingEphemeralKeyPair"); !json::isNullish(v))
    c.pairingEphemeralKeyPair = keyPairFrom(v);
  else c.pairingEphemeralKeyPair = crypto::generateKeyPair();
  c.signedIdentityKey = keyPairFrom(orThrow(json::require(j, "signedIdentityKey")));
  yyjson_val* spk = orThrow(json::require(j, "signedPreKey"));
  c.signedPreKey.keyId = u32(orThrow(json::require(spk, "keyId")));
  c.signedPreKey.keyPair = keyPairFrom(orThrow(json::require(spk, "keyPair")));
  c.signedPreKey.signature = orThrow(json::getBuffer(orThrow(json::require(spk, "signature"))));
  c.signedPreKey.timestampS = optInt(spk, "timestampS");
  c.registrationId = u32(orThrow(json::require(j, "registrationId")));
  c.advSecretKey = orThrow(json::getString(orThrow(json::require(j, "advSecretKey"))));
  if (auto* v = json::get(j, "processedHistoryMessages"); v && yyjson_is_arr(v))
    c.processedHistoryMessagesJson = json::toText(v);
  if (auto v = optInt(j, "nextPreKeyId")) c.nextPreKeyId = static_cast<uint32_t>(*v);
  if (auto v = optInt(j, "firstUnuploadedPreKeyId")) c.firstUnuploadedPreKeyId = static_cast<uint32_t>(*v);
  if (auto v = optInt(j, "accountSyncCounter")) c.accountSyncCounter = static_cast<uint32_t>(*v);
  if (auto* s = json::get(j, "accountSettings"); s && yyjson_is_obj(s)) {
    if (auto* v = json::get(s, "unarchiveChats"); v && yyjson_is_bool(v))
      c.accountSettings.unarchiveChats = orThrow(json::getBool(v));
    if (auto* v = json::get(s, "defaultDisappearingMode"); !json::isNullish(v))
      c.accountSettings.defaultDisappearingModeJson = json::toText(v);
  }
  if (auto* v = json::get(j, "registered"); v && yyjson_is_bool(v)) c.registered = orThrow(json::getBool(v));
  c.pairingCode = optString(j, "pairingCode");
  c.lastPropHash = optString(j, "lastPropHash");
  if (auto* v = json::get(j, "routingInfo"); !json::isNullish(v)) c.routingInfo = orThrow(json::getBuffer(v));
  if (auto* v = json::get(j, "additionalData"); !json::isNullish(v)) c.additionalDataJson = json::toText(v);

  if (auto* m = json::get(j, "me"); !json::isNullish(m)) {
    Me me;
    me.id = orThrow(json::getString(orThrow(json::require(m, "id"))));
    me.lid = optString(m, "lid");
    me.name = optString(m, "name");
    me.notify = optString(m, "notify");
    me.verifiedName = optString(m, "verifiedName");
    c.me = std::move(me);
  }
  if (auto* v = json::get(j, "account"); !json::isNullish(v)) c.account = accountFrom(v);
  json::forEachElement(json::get(j, "signalIdentities"), [&](yyjson_val* si) {
    SignalIdentity id;
    yyjson_val* ident = orThrow(json::require(si, "identifier"));
    if (yyjson_is_str(ident)) {
      id.name = orThrow(json::getString(ident));  // M1 format
    } else {
      id.name = orThrow(json::getString(orThrow(json::require(ident, "name"))));
      if (auto d = optInt(ident, "deviceId")) id.deviceId = static_cast<uint32_t>(*d);
    }
    id.identifierKey = orThrow(json::getBuffer(orThrow(json::require(si, "identifierKey"))));
    c.signalIdentities.push_back(std::move(id));
  });
  c.myAppStateKeyId = optString(j, "myAppStateKeyId");
  c.lastAccountSyncTimestamp = optInt(j, "lastAccountSyncTimestamp");
  c.platform = optString(j, "platform");
  return c;
}

std::optional<AuthCreds> loadCreds(const std::string& path) {
  auto text = readFile(path);
  if (!text) return std::nullopt;
  return credsFromJson(*text);  // present-but-corrupt throws
}

void saveCreds(const std::string& path, const AuthCreds& creds) { writeFileAtomic(path, credsToJson(creds)); }

}  // namespace wa::auth
