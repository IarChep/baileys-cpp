#include "auth/creds.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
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
  if (c.platform) j["platform"] = *c.platform;

  json ids = json::array();
  for (const auto& si : c.signalIdentities)
    ids.push_back({{"identifier", si.identifier}, {"identifierKey", base64Encode(si.identifierKey)}});
  j["signalIdentities"] = ids;

  // creds.json holds private keys: create the temp file 0600 from the start
  // (no world-readable window), then rename() so a crash mid-write never leaves
  // a truncated creds.json behind.
  const std::string data = j.dump();
  const std::string tmp = path + ".tmp";
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) throw std::runtime_error("saveCreds: failed to open " + tmp);
  ::fchmod(fd, 0600);  // O_CREAT mode does not apply to a pre-existing tmp file
  size_t off = 0;
  while (off < data.size()) {
    ssize_t n = ::write(fd, data.data() + off, data.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      ::unlink(tmp.c_str());
      throw std::runtime_error("saveCreds: failed to write " + tmp);
    }
    off += static_cast<size_t>(n);
  }
  if (::fsync(fd) != 0 || ::close(fd) != 0) {
    ::unlink(tmp.c_str());
    throw std::runtime_error("saveCreds: failed to flush " + tmp);
  }
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    ::unlink(tmp.c_str());
    throw std::runtime_error("saveCreds: failed to replace " + path);
  }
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
  if (j.contains("platform") && !j["platform"].is_null())
    c.platform = j["platform"].get<std::string>();

  if (j.contains("signalIdentities"))
    for (const auto& si : j["signalIdentities"])
      c.signalIdentities.push_back(
          {si.at("identifier").get<std::string>(), base64Decode(si.at("identifierKey").get<std::string>())});

  return c;
}

}  // namespace wa::auth
