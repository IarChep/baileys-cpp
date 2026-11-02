#include "json.h"
#include "types/contact.h"
#include "types/message.h"

namespace wa {

proto::MessageKey WAMessageKey::toProto() const {
  proto::MessageKey k;
  if (!remoteJid.empty()) k.set_remotejid(remoteJid);
  k.set_fromme(fromMe);
  if (!id.empty()) k.set_id(id);
  if (!participant.empty()) k.set_participant(participant);
  return k;
}

WAMessageKey WAMessageKey::fromProto(const proto::MessageKey& k) {
  WAMessageKey key;
  key.remoteJid = k.remotejid();
  key.fromMe = k.fromme();
  key.id = k.id();
  key.participant = k.participant();
  return key;
}

proto::WebMessageInfo WAMessage::toProto() const {
  proto::WebMessageInfo out = info;
  *out.mutable_key() = key.toProto();
  return out;
}

WAMessage WAMessage::fromProto(const proto::WebMessageInfo& info) { return fromProto(proto::WebMessageInfo(info)); }

WAMessage WAMessage::fromProto(proto::WebMessageInfo&& info) {
  WAMessage m;
  m.key = WAMessageKey::fromProto(info.key());
  m.info = std::move(info);
  m.info.clear_key();
  return m;
}

std::string messageKeyToJson(const WAMessageKey& k) {
  json::Writer w;
  auto* o = w.object();
  auto opt = [&](const char* name, const std::string& v) {
    if (!v.empty()) w.set(o, name, w.str(v));
  };
  opt("remoteJid", k.remoteJid);
  opt("remoteJidAlt", k.remoteJidAlt);
  opt("remoteJidUsername", k.remoteJidUsername);
  w.set(o, "fromMe", w.boolean(k.fromMe));
  opt("id", k.id);
  opt("participant", k.participant);
  opt("participantAlt", k.participantAlt);
  opt("participantUsername", k.participantUsername);
  opt("addressingMode", k.addressingMode);
  opt("server_id", k.serverId);
  if (k.isViewOnce) w.set(o, "isViewOnce", w.boolean(true));
  return w.write(o);
}

std::string GroupParticipant::toJson() const {
  json::Writer w;
  auto* o = w.object();
  w.set(o, "id", w.str(id));
  if (phoneNumber) w.set(o, "phoneNumber", w.str(*phoneNumber));
  if (lid) w.set(o, "lid", w.str(*lid));
  if (username) w.set(o, "username", w.str(*username));
  w.set(o, "admin", admin ? w.str(*admin) : w.null());
  if (isAdmin) w.set(o, "isAdmin", w.boolean(*isAdmin));
  if (isSuperAdmin) w.set(o, "isSuperAdmin", w.boolean(*isSuperAdmin));
  return w.write(o);
}

GroupParticipant GroupParticipant::fromJson(const std::string& text) {
  json::Doc doc = orThrow(json::Doc::parse(text));
  auto* r = doc.root();
  GroupParticipant p;
  auto str = [&](const char* k) -> std::optional<std::string> {
    auto* v = json::get(r, k);
    if (json::isNullish(v) || !yyjson_is_str(v)) return std::nullopt;
    return orThrow(json::getString(v));
  };
  p.id = str("id").value_or("");
  p.phoneNumber = str("phoneNumber");
  p.lid = str("lid");
  p.username = str("username");
  p.admin = str("admin");
  if (auto* v = json::get(r, "isAdmin"); yyjson_is_bool(v)) p.isAdmin = yyjson_get_bool(v);
  if (auto* v = json::get(r, "isSuperAdmin"); yyjson_is_bool(v)) p.isSuperAdmin = yyjson_get_bool(v);
  return p;
}

}  // namespace wa
