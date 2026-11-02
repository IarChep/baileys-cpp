#include "socket/newsletter.h"

#include <cctype>

#include "binary/node_utils.h"
#include "common.h"
#include "json.h"
#include "socket/mex.h"
#include "utils/image.h"
#include "wa_error.h"

namespace wa::socket {

using binary::BinaryNode;
using binary::node;

namespace {

std::string jsonStr(std::string_view s) {
  json::Writer w;
  return w.write(w.str(s));
}
// {"newsletter_id":jid}
std::string idVars(const std::string& jid) { return "{\"newsletter_id\":" + jsonStr(jid) + "}"; }

std::optional<std::string> str(yyjson_val* v) {
  if (!yyjson_is_str(v)) return std::nullopt;
  return orThrow(json::getString(v));
}
std::optional<int64_t> integer(yyjson_val* v) {  // a number or a numeric string (parseInt)
  if (yyjson_is_num(v)) return orThrow(json::getInt(v));
  if (yyjson_is_str(v)) return parseInt(orThrow(json::getString(v)));
  return std::nullopt;
}
std::optional<std::string> text(yyjson_val* v) {  // {text: ...} or a plain string
  if (auto s = str(v)) return s;
  return str(json::get(v, "text"));
}

// The GraphQL newsletter object (create response / metadata result): id,
// thread_metadata {name, description, invite, creation_time,
// subscribers_count, verification, picture}, viewer_metadata {mute, role}.
// Objects already in NewsletterMetadata's shape are read as such.
NewsletterMetadata parseNewsletter(yyjson_val* o) {
  NewsletterMetadata m;
  m.json = json::toText(o);
  m.id = str(json::get(o, "id")).value_or("");
  m.owner = str(json::get(o, "owner"));
  yyjson_val* thread = json::get(o, "thread_metadata");
  yyjson_val* src = yyjson_is_obj(thread) ? thread : o;
  m.name = text(json::get(src, "name")).value_or("");
  m.description = text(json::get(src, "description"));
  m.invite = str(json::get(src, "invite"));
  m.creationTime = integer(json::get(src, "creation_time"));
  m.subscribers = integer(json::get(src, yyjson_is_obj(thread) ? "subscribers_count" : "subscribers"));
  m.verification = str(json::get(src, "verification"));
  if (yyjson_val* pic = json::get(src, "picture"); yyjson_is_obj(pic)) {
    NewsletterMetadata::Picture p;
    p.id = str(json::get(pic, "id"));
    p.url = str(json::get(pic, "url"));
    p.directPath = str(json::get(pic, "direct_path"));
    if (!p.directPath) p.directPath = str(json::get(pic, "directPath"));
    p.mediaKey = str(json::get(pic, "mediaKey"));
    m.picture = p;
  }
  yyjson_val* viewer = json::get(o, "viewer_metadata");
  m.muteState = yyjson_is_obj(viewer) ? str(json::get(viewer, "mute")) : str(json::get(o, "mute_state"));
  if (yyjson_is_obj(viewer)) m.role = str(json::get(viewer, "role"));
  return m;
}

}  // namespace

NewsletterSocket::NewsletterSocket(auth::Config cfg, auth::AuthState& auth) : GroupsSocket(std::move(cfg), auth) {}

NewsletterSocket::~NewsletterSocket() { shutdown(); }

NewsletterMetadata NewsletterSocket::newsletterCreate(const std::string& name,
                                                      const std::optional<std::string>& description) {
  const std::string vars = "{\"input\":{\"name\":" + jsonStr(name) +
                           ",\"description\":" + (description ? jsonStr(*description) : "null") + "}}";
  const std::string raw = executeWMexQuery(vars, mex::QueryIds::Create, mex::XWAPaths::NewsletterCreate);
  const json::Doc doc = orThrow(json::Doc::parse(raw));
  if (!yyjson_is_obj(doc.root())) throw WaError("Failed to newsletter create, unexpected response structure.", 400);
  return parseNewsletter(doc.root());
}

std::string NewsletterSocket::newsletterUpdate(const std::string& jid, const NewsletterUpdate& updates) {
  std::string u = "{";
  auto add = [&](const char* k, const std::optional<std::string>& v) {
    if (v) u += std::string("\"") + k + "\":" + jsonStr(*v) + ",";
  };
  add("name", updates.name);
  add("description", updates.description);
  add("picture", updates.picture);
  u += "\"settings\":null}";
  return executeWMexQuery("{\"newsletter_id\":" + jsonStr(jid) + ",\"updates\":" + u + "}",
                          mex::QueryIds::UpdateMetadata, "xwa2_newsletter_update");
}

std::string NewsletterSocket::newsletterSubscribers(const std::string& jid) {
  return executeWMexQuery(idVars(jid), mex::QueryIds::Subscribers, mex::XWAPaths::NewsletterSubscribers);
}

std::optional<NewsletterMetadata> NewsletterSocket::newsletterMetadata(const std::string& type,
                                                                       const std::string& key) {
  std::string upper = type;
  for (char& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  const std::string vars =
      "{\"fetch_creation_time\":true,\"fetch_full_image\":true,\"fetch_viewer_metadata\":true,\"input\":{\"key\":" +
      jsonStr(key) + ",\"type\":" + jsonStr(upper) + "}}";
  const std::string raw = executeWMexQuery(vars, mex::QueryIds::Metadata, mex::XWAPaths::NewsletterMetadata);
  const json::Doc doc = orThrow(json::Doc::parse(raw));
  yyjson_val* r = doc.root();
  if (!yyjson_is_obj(r)) return std::nullopt;
  if (yyjson_is_str(json::get(r, "id"))) return parseNewsletter(r);
  yyjson_val* inner = json::get(r, "result");
  if (yyjson_is_obj(inner) && json::get(inner, "id")) return parseNewsletter(inner);
  return std::nullopt;
}

std::string NewsletterSocket::newsletterFollow(const std::string& jid) {
  return executeWMexQuery(idVars(jid), mex::QueryIds::Follow, mex::XWAPaths::NewsletterJoinV2);
}

std::string NewsletterSocket::newsletterUnfollow(const std::string& jid) {
  return executeWMexQuery(idVars(jid), mex::QueryIds::Unfollow, mex::XWAPaths::NewsletterLeaveV2);
}

std::string NewsletterSocket::newsletterMute(const std::string& jid) {
  return executeWMexQuery(idVars(jid), mex::QueryIds::Mute, mex::XWAPaths::NewsletterMuteV2);
}

std::string NewsletterSocket::newsletterUnmute(const std::string& jid) {
  return executeWMexQuery(idVars(jid), mex::QueryIds::Unmute, mex::XWAPaths::NewsletterUnmuteV2);
}

std::string NewsletterSocket::newsletterUpdateName(const std::string& jid, const std::string& name) {
  NewsletterUpdate u;
  u.name = name;
  return newsletterUpdate(jid, u);
}

std::string NewsletterSocket::newsletterUpdateDescription(const std::string& jid, const std::string& description) {
  NewsletterUpdate u;
  u.description = description;
  return newsletterUpdate(jid, u);
}

std::string NewsletterSocket::newsletterUpdatePicture(const std::string& jid, const utils::MediaInput& content) {
  NewsletterUpdate u;
  u.picture = base64Encode(utils::generateProfilePicture(utils::readMediaInput(content, httpOptions())));
  return newsletterUpdate(jid, u);
}

std::string NewsletterSocket::newsletterRemovePicture(const std::string& jid) {
  NewsletterUpdate u;
  u.picture = "";
  return newsletterUpdate(jid, u);
}

void NewsletterSocket::newsletterReactMessage(const std::string& jid, const std::string& serverId,
                                              const std::optional<std::string>& reaction) {
  const bool has = reaction && !reaction->empty();
  BinaryNode msg =
      node("message", {{"to", jid}, {"type", "reaction"}, {"server_id", serverId}, {"id", generateMessageTag()}},
           std::vector<BinaryNode>{has ? node("reaction", {{"code", *reaction}}) : node("reaction")});
  if (!has) msg.attrs["edit"] = "7";
  query(msg);
}

BinaryNode NewsletterSocket::newsletterFetchMessages(const std::string& jid, int count, std::optional<int64_t> since,
                                                     std::optional<int64_t> after) {
  BinaryNode updates = node("message_updates", {{"count", std::to_string(count)}});
  if (since) updates.attrs["since"] = std::to_string(*since);
  if (after && *after) updates.attrs["after"] = std::to_string(*after);
  return query(node("iq", {{"id", generateMessageTag()}, {"type", "get"}, {"xmlns", "newsletter"}, {"to", jid}},
                    std::vector<BinaryNode>{updates}));
}

std::optional<std::string> NewsletterSocket::subscribeNewsletterUpdates(const std::string& jid) {
  const BinaryNode result =
      query(node("iq", {{"id", generateMessageTag()}, {"type", "set"}, {"xmlns", "newsletter"}, {"to", jid}},
                 std::vector<BinaryNode>{node("live_updates", {}, std::vector<BinaryNode>{})}));
  const BinaryNode* live = binary::getChild(result, "live_updates");
  if (!live) return std::nullopt;
  auto d = binary::attr(*live, "duration");
  if (!d || d->empty()) return std::nullopt;
  return d;
}

int64_t NewsletterSocket::newsletterAdminCount(const std::string& jid) {
  const std::string raw = executeWMexQuery(idVars(jid), mex::QueryIds::AdminCount, mex::XWAPaths::NewsletterAdminCount);
  const json::Doc doc = orThrow(json::Doc::parse(raw));
  return integer(json::get(doc.root(), "admin_count")).value_or(0);
}

void NewsletterSocket::newsletterChangeOwner(const std::string& jid, const std::string& newOwnerJid) {
  executeWMexQuery("{\"newsletter_id\":" + jsonStr(jid) + ",\"user_id\":" + jsonStr(newOwnerJid) + "}",
                   mex::QueryIds::ChangeOwner, mex::XWAPaths::NewsletterChangeOwner);
}

void NewsletterSocket::newsletterDemote(const std::string& jid, const std::string& userJid) {
  executeWMexQuery("{\"newsletter_id\":" + jsonStr(jid) + ",\"user_id\":" + jsonStr(userJid) + "}",
                   mex::QueryIds::Demote, mex::XWAPaths::NewsletterDemote);
}

void NewsletterSocket::newsletterDelete(const std::string& jid) {
  executeWMexQuery(idVars(jid), mex::QueryIds::Delete, mex::XWAPaths::NewsletterDeleteV2);
}

}  // namespace wa::socket
