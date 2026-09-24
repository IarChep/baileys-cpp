#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <fstream>
#include <sstream>

#include "auth/creds.h"
#include "json.h"

namespace wa::auth {
namespace {

using json::Writer;

yyjson_mut_val* keyPairJson(Writer& w, const crypto::KeyPair& kp) {
  yyjson_mut_val* o = w.object();
  w.set(o, "private", w.str(base64Encode(kp.priv)));
  w.set(o, "public", w.str(base64Encode(kp.pub)));
  return o;
}

crypto::KeyPair keyPairFrom(yyjson_val* j) {
  return {base64Decode(json::getString(json::require(j, "private"))),
          base64Decode(json::getString(json::require(j, "public")))};
}

std::optional<std::string> optString(yyjson_val* obj, const char* key) {
  yyjson_val* v = json::get(obj, key);
  if (json::isNullish(v)) return std::nullopt;
  return json::getString(v);
}

uint32_t u32(yyjson_val* v) { return static_cast<uint32_t>(json::getInt(v)); }

}  // namespace

void saveCreds(const std::string& path, const AuthCreds& c) {
  Writer w;
  yyjson_mut_val* j = w.object();
  w.set(j, "noiseKey", keyPairJson(w, c.noiseKey));
  w.set(j, "signedIdentityKey", keyPairJson(w, c.signedIdentityKey));
  yyjson_mut_val* spk = w.object();
  w.set(spk, "keyId", w.integer(c.signedPreKey.keyId));
  w.set(spk, "keyPair", keyPairJson(w, c.signedPreKey.keyPair));
  w.set(spk, "signature", w.str(base64Encode(c.signedPreKey.signature)));
  w.set(j, "signedPreKey", spk);
  w.set(j, "registrationId", w.integer(c.registrationId));
  w.set(j, "advSecretKey", w.str(c.advSecretKey));
  w.set(j, "registered", w.boolean(c.registered));
  w.set(j, "nextPreKeyId", w.integer(c.nextPreKeyId));
  w.set(j, "firstUnuploadedPreKeyId", w.integer(c.firstUnuploadedPreKeyId));

  if (c.me) {
    yyjson_mut_val* m = w.object();
    w.set(m, "id", w.str(c.me->id));
    if (c.me->lid) w.set(m, "lid", w.str(*c.me->lid));
    if (c.me->name) w.set(m, "name", w.str(*c.me->name));
    w.set(j, "me", m);
  }
  if (c.account) w.set(j, "account", w.str(base64Encode(*c.account)));
  if (c.routingInfo) w.set(j, "routingInfo", w.str(base64Encode(*c.routingInfo)));
  if (c.platform) w.set(j, "platform", w.str(*c.platform));

  yyjson_mut_val* ids = w.array();
  for (const auto& si : c.signalIdentities) {
    yyjson_mut_val* o = w.object();
    w.set(o, "identifier", w.str(si.identifier));
    w.set(o, "identifierKey", w.str(base64Encode(si.identifierKey)));
    w.push(ids, o);
  }
  w.set(j, "signalIdentities", ids);

  // creds.json holds private keys: create the temp file 0600 from the start
  // (no world-readable window), then rename() so a crash mid-write never leaves
  // a truncated creds.json behind.
  const std::string data = w.write(j);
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
  std::ifstream in(path, std::ios::binary);
  if (!in) return std::nullopt;
  std::ostringstream text;
  text << in.rdbuf();
  // A present-but-corrupt file throws; only a missing file yields nullopt.
  json::Doc doc(text.str());
  yyjson_val* j = doc.root();

  AuthCreds c;
  c.noiseKey = keyPairFrom(json::require(j, "noiseKey"));
  c.signedIdentityKey = keyPairFrom(json::require(j, "signedIdentityKey"));
  yyjson_val* spk = json::require(j, "signedPreKey");
  c.signedPreKey = {u32(json::require(spk, "keyId")), keyPairFrom(json::require(spk, "keyPair")),
                    base64Decode(json::getString(json::require(spk, "signature")))};
  c.registrationId = u32(json::require(j, "registrationId"));
  c.advSecretKey = json::getString(json::require(j, "advSecretKey"));
  if (yyjson_val* v = json::get(j, "registered"); !json::isNullish(v)) c.registered = json::getBool(v);
  if (yyjson_val* v = json::get(j, "nextPreKeyId"); !json::isNullish(v)) c.nextPreKeyId = u32(v);
  if (yyjson_val* v = json::get(j, "firstUnuploadedPreKeyId"); !json::isNullish(v))
    c.firstUnuploadedPreKeyId = u32(v);

  if (yyjson_val* m = json::get(j, "me"); !json::isNullish(m)) {
    Me me;
    me.id = json::getString(json::require(m, "id"));
    me.lid = optString(m, "lid");
    me.name = optString(m, "name");
    c.me = me;
  }
  if (auto v = optString(j, "account")) c.account = base64Decode(*v);
  if (auto v = optString(j, "routingInfo")) c.routingInfo = base64Decode(*v);
  c.platform = optString(j, "platform");

  json::forEachElement(json::get(j, "signalIdentities"), [&](yyjson_val* si) {
    c.signalIdentities.push_back({json::getString(json::require(si, "identifier")),
                                  base64Decode(json::getString(json::require(si, "identifierKey")))});
  });
  return c;
}

}  // namespace wa::auth
