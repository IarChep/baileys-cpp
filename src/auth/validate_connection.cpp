#include "auth/validate_connection.h"

#include <cctype>
#include <stdexcept>

#include "binary/jid.h"
#include "common.h"
#include "crypto/cipher.h"
#include "crypto/curve.h"
#include "wa_error.h"

namespace wa::auth {
namespace {

using binary::BinaryNode;

// generics.ts:89 — big-endian encode of an integer into `t` bytes.
Bytes encodeBigEndian(uint32_t value, size_t t = 4) {
  Bytes a(t);
  for (size_t i = t; i-- > 0;) {
    a[i] = static_cast<uint8_t>(value & 0xff);
    value >>= 8;
  }
  return a;
}

std::string bytesToStr(const Bytes& b) { return std::string(b.begin(), b.end()); }
Bytes strToBytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

// Defaults/index.ts:18-20 — verbatim byte arrays.
const Bytes WA_ADV_ACCOUNT_SIG_PREFIX{6, 0};
const Bytes WA_ADV_DEVICE_SIG_PREFIX{6, 1};
const Bytes WA_ADV_HOSTED_ACCOUNT_SIG_PREFIX{6, 5};

Bytes concat(std::initializer_list<Bytes> parts) {
  Bytes out;
  for (const auto& p : parts) out.insert(out.end(), p.begin(), p.end());
  return out;
}

bool isAndroidBrowser(const Config& cfg) {  // browser[1].toLocaleLowerCase().includes('android')
  std::string b = cfg.browser[1];
  for (char& c : b) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return b.find("android") != std::string::npos;
}

// validate-connection.ts:16 getUserAgent — the config subset the pairing path needs.
void fillUserAgent(proto::ClientPayload_UserAgent* ua, const Config& cfg) {
  auto* v = ua->mutable_appversion();
  v->set_primary(cfg.version[0]);
  v->set_secondary(cfg.version[1]);
  v->set_tertiary(cfg.version[2]);
  ua->set_platform(isAndroidBrowser(cfg) ? proto::ClientPayload_UserAgent_Platform_ANDROID
                                         : proto::ClientPayload_UserAgent_Platform_WEB);
  ua->set_releasechannel(proto::ClientPayload_UserAgent_ReleaseChannel_RELEASE);
  ua->set_osversion("0.1");
  ua->set_device("Desktop");
  ua->set_osbuildnumber("0.1");
  ua->set_localelanguageiso6391("en");
  ua->set_mnc("000");
  ua->set_mcc("000");
  ua->set_localecountryiso31661alpha2(cfg.countryCode);
}

// validate-connection.ts:56 getClientPayload (base fields, non-android path).
proto::ClientPayload baseClientPayload(const Config& cfg) {
  proto::ClientPayload p;
  p.set_connecttype(proto::ClientPayload_ConnectType_WIFI_UNKNOWN);
  p.set_connectreason(proto::ClientPayload_ConnectReason_USER_ACTIVATED);
  fillUserAgent(p.mutable_useragent(), cfg);
  // validate-connection.ts getWebInfo (PLATFORM_MAP); none for Android.
  if (!isAndroidBrowser(cfg)) {
    auto sub = proto::ClientPayload_WebInfo_WebSubPlatform_WEB_BROWSER;
    if (cfg.syncFullHistory && cfg.browser[1] == "Desktop") {
      if (cfg.browser[0] == "Mac OS") sub = proto::ClientPayload_WebInfo_WebSubPlatform_DARWIN;
      if (cfg.browser[0] == "Windows") sub = proto::ClientPayload_WebInfo_WebSubPlatform_WIN_HYBRID;
    }
    p.mutable_webinfo()->set_websubplatform(sub);
  }
  if (cfg.pushName && !cfg.pushName->empty()) p.set_pushname(*cfg.pushName);
  return p;
}

// validate-connection.ts:88 getPlatformType — default CHROME for "Chrome".
proto::DeviceProps_PlatformType getPlatformType(const std::string& browser) {
  if (browser == "Android" || browser == "android" || browser == "ANDROID")
    return proto::DeviceProps_PlatformType_ANDROID_PHONE;
  proto::DeviceProps_PlatformType out;
  std::string up = browser;
  for (auto& c : up) c = static_cast<char>(::toupper(c));
  if (proto::DeviceProps_PlatformType_Parse(up, &out)) return out;
  return proto::DeviceProps_PlatformType_CHROME;
}

}  // namespace

proto::ClientPayload generateLoginNode(const std::string& userJid, const Config& cfg) {
  auto jid = binary::jidDecode(userJid);
  proto::ClientPayload p = baseClientPayload(cfg);
  p.set_passive(true);
  p.set_pull(true);
  const auto username = parseUint(jid.user);
  if (!username) throw WaError("cannot log in: bad user in " + userJid, 400);
  p.set_username(*username);
  p.set_device(jid.device);
  p.set_liddbmigrated(false);
  return p;
}

proto::ClientPayload generateRegistrationNode(const AuthCreds& creds, const Config& cfg) {
  // buildHash = md5(join(version, "."))
  std::string versionStr = std::to_string(cfg.version[0]) + "." +
                           std::to_string(cfg.version[1]) + "." +
                           std::to_string(cfg.version[2]);
  Bytes buildHash = crypto::md5(strToBytes(versionStr));

  // DeviceProps — validate-connection.ts:110
  proto::DeviceProps companion;
  companion.set_os(cfg.browser[0]);
  companion.set_platformtype(getPlatformType(cfg.browser[1]));
  companion.set_requirefullsync(cfg.syncFullHistory);
  auto* hsc = companion.mutable_historysyncconfig();
  hsc->set_storagequotamb(10240);
  hsc->set_inlineinitialpayloadine2eemsg(true);
  hsc->set_supportcallloghistory(false);
  hsc->set_supportbotuseragentchathistory(true);
  hsc->set_supportcagreactionsandpolls(true);
  hsc->set_supportbizhostedmsg(true);
  hsc->set_supportrecentsyncchunkmessagecounttuning(true);
  hsc->set_supporthostedgroupmsg(true);
  hsc->set_supportfbidbotchathistory(true);
  hsc->set_supportmessageassociation(true);
  hsc->set_supportgrouphistory(false);
  auto* cv = companion.mutable_version();
  cv->set_primary(10);
  cv->set_secondary(15);
  cv->set_tertiary(7);
  std::string companionProto = companion.SerializeAsString();

  proto::ClientPayload p = baseClientPayload(cfg);
  p.set_passive(false);
  p.set_pull(false);
  auto* d = p.mutable_devicepairingdata();
  d->set_buildhash(bytesToStr(buildHash));
  d->set_deviceprops(companionProto);
  d->set_eregid(bytesToStr(encodeBigEndian(creds.registrationId)));
  d->set_ekeytype(std::string(1, '\x05'));  // KEY_BUNDLE_TYPE
  d->set_eident(bytesToStr(creds.signedIdentityKey.pub));
  d->set_eskeyid(bytesToStr(encodeBigEndian(creds.signedPreKey.keyId, 3)));
  d->set_eskeyval(bytesToStr(creds.signedPreKey.keyPair.pub));
  d->set_eskeysig(bytesToStr(creds.signedPreKey.signature));
  return p;
}

// companion-reg-client-utils.ts — CompanionWebClientType mapping.
std::string getPlatformId(const std::string& browser) {
  std::string up = browser;
  for (char& c : up) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  proto::DeviceProps_PlatformType t;
  if (proto::DeviceProps_PlatformType_Parse(up, &t) && t != 0) return std::to_string(static_cast<int>(t));
  return "1";  // chrome
}

std::string getCompanionPlatformId(const std::array<std::string, 2>& browser) {
  const std::string& os = browser[0];
  const std::string& name = browser[1];
  int type;
  if (name == "Desktop") {
    type = (os == "Windows") ? 8 /*UWP*/ : 7 /*ELECTRON*/;
  } else if (name == "Chrome") type = 1;
  else if (name == "Edge") type = 2;
  else if (name == "Firefox") type = 3;
  else if (name == "IE") type = 4;
  else if (name == "Opera") type = 5;
  else if (name == "Safari") type = 6;
  else type = 9;  // OTHER_WEB_CLIENT
  return std::to_string(type);
}

std::string bytesToCrockford(const Bytes& data) {
  static constexpr char kChars[] = "123456789ABCDEFGHJKLMNPQRSTVWXYZ";
  uint32_t value = 0;  // JS numbers under << / >>>: only the low bits matter
  int bitCount = 0;
  std::string out;
  for (uint8_t b : data) {
    value = (value << 8) | b;
    bitCount += 8;
    while (bitCount >= 5) {
      out += kChars[(value >> (bitCount - 5)) & 31];
      bitCount -= 5;
    }
  }
  if (bitCount > 0) out += kChars[(value << (5 - bitCount)) & 31];
  return out;
}

Bytes derivePairingCodeKey(const std::string& pairingCode, const Bytes& salt) {
  return crypto::pbkdf2Sha256(Bytes(pairingCode.begin(), pairingCode.end()), salt, 2u << 16, 32);
}

Bytes wrapCompanionEphemeralPub(const std::string& pairingCode, const Bytes& ephemeralPub) {
  const Bytes salt = crypto::randomBytes(32);
  const Bytes iv = crypto::randomBytes(16);
  const Bytes ciphered = crypto::aesCtr(ephemeralPub, derivePairingCodeKey(pairingCode, salt), iv);
  Bytes out = salt;
  out.insert(out.end(), iv.begin(), iv.end());
  out.insert(out.end(), ciphered.begin(), ciphered.end());
  return out;
}

Bytes unwrapPrimaryEphemeralPub(const std::string& pairingCode, const Bytes& wrapped) {
  if (wrapped.size() < 80) throw std::runtime_error("wrapped primary ephemeral key too short");
  const Bytes salt(wrapped.begin(), wrapped.begin() + 32);
  const Bytes iv(wrapped.begin() + 32, wrapped.begin() + 48);
  const Bytes payload(wrapped.begin() + 48, wrapped.begin() + 80);
  return crypto::aesCtr(payload, derivePairingCodeKey(pairingCode, salt), iv);
}

CompanionFinish companionFinish(const AuthCreds& creds, const Bytes& primaryIdentityPub,
                                const Bytes& wrappedPrimaryEphemeralPub) {
  if (!creds.pairingCode) throw std::runtime_error("no pairing code requested");
  const Bytes codePairingPublicKey = unwrapPrimaryEphemeralPub(*creds.pairingCode, wrappedPrimaryEphemeralPub);
  const Bytes companionSharedKey = crypto::sharedKey(creds.pairingEphemeralKeyPair.priv, codePairingPublicKey);
  const Bytes random = crypto::randomBytes(32);
  const Bytes linkCodeSalt = crypto::randomBytes(32);
  const std::string info = "link_code_pairing_key_bundle_encryption_key";
  const Bytes expanded = crypto::hkdf(companionSharedKey, 32, linkCodeSalt, Bytes(info.begin(), info.end()));
  Bytes payload = creds.signedIdentityKey.pub;
  payload.insert(payload.end(), primaryIdentityPub.begin(), primaryIdentityPub.end());
  payload.insert(payload.end(), random.begin(), random.end());
  const Bytes iv = crypto::randomBytes(12);
  const Bytes encrypted = crypto::aesGcmEncrypt(payload, expanded, iv, {});

  CompanionFinish f;
  f.wrappedKeyBundle = linkCodeSalt;
  f.wrappedKeyBundle.insert(f.wrappedKeyBundle.end(), iv.begin(), iv.end());
  f.wrappedKeyBundle.insert(f.wrappedKeyBundle.end(), encrypted.begin(), encrypted.end());
  const Bytes identitySharedKey = crypto::sharedKey(creds.signedIdentityKey.priv, primaryIdentityPub);
  Bytes identityPayload = companionSharedKey;
  identityPayload.insert(identityPayload.end(), identitySharedKey.begin(), identitySharedKey.end());
  identityPayload.insert(identityPayload.end(), random.begin(), random.end());
  const std::string advInfo = "adv_secret";
  f.advSecretKey = base64Encode(crypto::hkdf(identityPayload, 32, {}, Bytes(advInfo.begin(), advInfo.end())));
  return f;
}

std::string buildPairingQRData(const std::string& ref, const std::string& noiseKeyB64,
                               const std::string& identityKeyB64, const std::string& advB64,
                               const std::string& platformId) {
  return "https://wa.me/settings/linked_devices#" + ref + "," + noiseKeyB64 + "," +
         identityKeyB64 + "," + advB64 + "," + platformId;
}

// validate-connection.ts:256 — re-encode ADVSignedDeviceIdentity WITHOUT the
// accountSignatureKey field (unless includeSignatureKey && non-empty).
Bytes encodeSignedDeviceIdentity(proto::ADVSignedDeviceIdentity account, bool includeSignatureKey) {
  if (!includeSignatureKey || account.accountsignaturekey().empty()) {
    account.clear_accountsignaturekey();
  }
  std::string s = account.SerializeAsString();
  return strToBytes(s);
}

PairingResult configureSuccessfulPairing(const BinaryNode& stanza, const AuthCreds& creds) {
  auto it = stanza.attrs.find("id");
  std::string msgId = it != stanza.attrs.end() ? it->second : "";

  const BinaryNode* pairSuccess = binary::getChild(stanza, "pair-success");
  if (!pairSuccess) throw std::runtime_error("Missing pair-success node");

  const BinaryNode* deviceIdentityNode = binary::getChild(*pairSuccess, "device-identity");
  const BinaryNode* platformNode = binary::getChild(*pairSuccess, "platform");
  const BinaryNode* deviceNode = binary::getChild(*pairSuccess, "device");
  const BinaryNode* businessNode = binary::getChild(*pairSuccess, "biz");

  if (!deviceIdentityNode || !deviceNode) {
    throw std::runtime_error("Missing device-identity or device in pair success node");
  }

  auto attr = [](const BinaryNode* n, const std::string& k) -> std::optional<std::string> {
    if (!n) return std::nullopt;
    auto i = n->attrs.find(k);
    if (i == n->attrs.end()) return std::nullopt;
    return i->second;
  };

  // device-identity content is raw bytes.
  const Bytes* diContent = std::get_if<Bytes>(&deviceIdentityNode->content);
  if (!diContent) throw std::runtime_error("device-identity has no binary content");

  proto::ADVSignedDeviceIdentityHMAC hmacMsg;
  if (!hmacMsg.ParseFromArray(diContent->data(), static_cast<int>(diContent->size())))
    throw std::runtime_error("Failed to decode ADVSignedDeviceIdentityHMAC");

  Bytes hmacPrefix;
  if (hmacMsg.has_accounttype() && hmacMsg.accounttype() == proto::HOSTED) {
    hmacPrefix = WA_ADV_HOSTED_ACCOUNT_SIG_PREFIX;
  }

  Bytes details = strToBytes(hmacMsg.details());
  Bytes advSecret = base64Decode(creds.advSecretKey);
  Bytes advSign = crypto::hmacSha256(advSecret, concat({hmacPrefix, details}));
  Bytes hmac = strToBytes(hmacMsg.hmac());
  if (hmac != advSign) {
    throw std::runtime_error("Invalid account signature");
  }

  proto::ADVSignedDeviceIdentity account;
  if (!account.ParseFromArray(details.data(), static_cast<int>(details.size())))
    throw std::runtime_error("Failed to decode ADVSignedDeviceIdentity");

  Bytes accountSignatureKey = strToBytes(account.accountsignaturekey());
  Bytes accountSignature = strToBytes(account.accountsignature());
  Bytes deviceDetails = strToBytes(account.details());

  proto::ADVDeviceIdentity deviceIdentity;
  if (!deviceIdentity.ParseFromArray(deviceDetails.data(),
                                     static_cast<int>(deviceDetails.size())))
    throw std::runtime_error("Failed to decode ADVDeviceIdentity");

  const Bytes& accountSigPrefix = (deviceIdentity.devicetype() == proto::HOSTED)
                                      ? WA_ADV_HOSTED_ACCOUNT_SIG_PREFIX
                                      : WA_ADV_ACCOUNT_SIG_PREFIX;
  Bytes accountMsg = concat({accountSigPrefix, deviceDetails, creds.signedIdentityKey.pub});
  if (!crypto::verify(accountSignatureKey, accountMsg, accountSignature)) {
    throw std::runtime_error("Failed to verify account signature");
  }

  Bytes deviceMsg = concat({WA_ADV_DEVICE_SIG_PREFIX, deviceDetails,
                            creds.signedIdentityKey.pub, accountSignatureKey});
  Bytes deviceSignature = crypto::sign(creds.signedIdentityKey.priv, deviceMsg);
  account.set_devicesignature(bytesToStr(deviceSignature));

  // signal.ts createSignalIdentity — identifierKey = signalPubKey(accountSignatureKey).
  SignalIdentity identity;
  identity.name = attr(deviceNode, "lid").value_or("");
  identity.deviceId = 0;
  identity.identifierKey = crypto::signalPubKey(accountSignatureKey);

  Bytes accountEnc = encodeSignedDeviceIdentity(account, /*includeSignatureKey=*/false);

  BinaryNode reply;
  reply.tag = "iq";
  reply.attrs = {{"to", binary::kSWhatsAppNet}, {"type", "result"}, {"id", msgId}};
  BinaryNode deviceIdentityReply;
  deviceIdentityReply.tag = "device-identity";
  deviceIdentityReply.attrs = {{"key-index", std::to_string(deviceIdentity.keyindex())}};
  deviceIdentityReply.content = accountEnc;
  BinaryNode pairDeviceSign;
  pairDeviceSign.tag = "pair-device-sign";
  pairDeviceSign.content = std::vector<BinaryNode>{deviceIdentityReply};
  reply.content = std::vector<BinaryNode>{pairDeviceSign};

  PairingResult result;
  result.reply = std::move(reply);
  result.me.id = attr(deviceNode, "jid").value_or("");
  result.me.lid = attr(deviceNode, "lid");
  result.me.name = attr(businessNode, "name");
  result.account = strToBytes(account.SerializeAsString());
  result.identity = std::move(identity);
  result.platform = attr(platformNode, "name");
  return result;
}

}  // namespace wa::auth
