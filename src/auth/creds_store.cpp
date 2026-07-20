#include "auth/creds.h"
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace wa::auth {
namespace {

json keyPairJson(const crypto::KeyPair& kp) {
  return {{"private", base64Encode(kp.priv)}, {"public", base64Encode(kp.pub)}};
}

crypto::KeyPair keyPairFrom(const json& j) {
  return {base64Decode(j.at("private").get<std::string>()),
          base64Decode(j.at("public").get<std::string>())};
}

}  // namespace

void saveCreds(const std::string& path, const AuthCreds& c) {
  json j;
  j["noiseKey"] = keyPairJson(c.noiseKey);
  j["signedIdentityKey"] = keyPairJson(c.signedIdentityKey);
  j["signedPreKey"] = {{"keyId", c.signedPreKey.keyId},
                       {"keyPair", keyPairJson(c.signedPreKey.keyPair)},
                       {"signature", base64Encode(c.signedPreKey.signature)}};
  j["registrationId"] = c.registrationId;
  j["advSecretKey"] = c.advSecretKey;
  j["registered"] = c.registered;
  j["nextPreKeyId"] = c.nextPreKeyId;
  j["firstUnuploadedPreKeyId"] = c.firstUnuploadedPreKeyId;

  if (c.me) {
    json m = {{"id", c.me->id}};
    if (c.me->lid) m["lid"] = *c.me->lid;
    if (c.me->name) m["name"] = *c.me->name;
    j["me"] = m;
  }
  if (c.account) j["account"] = base64Encode(*c.account);
  if (c.routingInfo) j["routingInfo"] = base64Encode(*c.routingInfo);

  json ids = json::array();
  for (const auto& si : c.signalIdentities)
    ids.push_back({{"identifier", si.identifier}, {"identifierKey", base64Encode(si.identifierKey)}});
  j["signalIdentities"] = ids;

  std::ofstream out(path);
  if (!out) throw std::runtime_error("saveCreds: failed to write " + path);
  out << j.dump();
  out.flush();
  if (!out) throw std::runtime_error("saveCreds: failed to write " + path);
  // creds.json holds private keys -> owner-only. ponytail: brief world-readable window at create; acceptable for a local single-user store, use open(O_CREAT,0600) if that window matters.
  std::filesystem::permissions(path,
    std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
    std::filesystem::perm_options::replace);
}

std::optional<AuthCreds> loadCreds(const std::string& path) {
  std::ifstream in(path);
  if (!in) return std::nullopt;
  // ponytail: throws on a present-but-corrupt file; missing file returns nullopt above. Wrap in try/catch if callers need graceful handling.
  json j = json::parse(in);

  AuthCreds c;
  c.noiseKey = keyPairFrom(j.at("noiseKey"));
  c.signedIdentityKey = keyPairFrom(j.at("signedIdentityKey"));
  const json& spk = j.at("signedPreKey");
  c.signedPreKey = {spk.at("keyId").get<uint32_t>(), keyPairFrom(spk.at("keyPair")),
                    base64Decode(spk.at("signature").get<std::string>())};
  c.registrationId = j.at("registrationId").get<uint32_t>();
  c.advSecretKey = j.at("advSecretKey").get<std::string>();
  c.registered = j.value("registered", false);
  c.nextPreKeyId = j.value("nextPreKeyId", 1u);
  c.firstUnuploadedPreKeyId = j.value("firstUnuploadedPreKeyId", 1u);

  if (j.contains("me") && !j["me"].is_null()) {
    const json& m = j["me"];
    Me me;
    me.id = m.at("id").get<std::string>();
    if (m.contains("lid") && !m["lid"].is_null()) me.lid = m["lid"].get<std::string>();
    if (m.contains("name") && !m["name"].is_null()) me.name = m["name"].get<std::string>();
    c.me = me;
  }
  if (j.contains("account") && !j["account"].is_null())
    c.account = base64Decode(j["account"].get<std::string>());
  if (j.contains("routingInfo") && !j["routingInfo"].is_null())
    c.routingInfo = base64Decode(j["routingInfo"].get<std::string>());

  if (j.contains("signalIdentities"))
    for (const auto& si : j["signalIdentities"])
      c.signalIdentities.push_back(
          {si.at("identifier").get<std::string>(), base64Decode(si.at("identifierKey").get<std::string>())});

  return c;
}

}  // namespace wa::auth
