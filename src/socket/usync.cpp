#include "socket/usync.h"

#include <algorithm>

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "common.h"
#include "wa_error.h"
#include "wa_proto.h"

namespace wa::socket {

using binary::attr;
using binary::attrOr;
using binary::BinaryNode;
using binary::node;

namespace {

int64_t num(const std::string& s) {  // JS unary +
  return parseInt(s).value_or(0);
}

BinaryNode queryElement(USyncProtocol p) {
  switch (p) {
    case USyncProtocol::Devices: return node("devices", {{"version", "2"}});
    case USyncProtocol::Bot: return node("bot", {}, std::vector<BinaryNode>{node("profile", {{"v", "1"}})});
    case USyncProtocol::Business: return node("business", {}, std::vector<BinaryNode>{node("verified_name")});
    default: return node(protocolName(p));
  }
}

std::optional<BinaryNode> userElement(USyncProtocol p, const USyncUser& u) {
  switch (p) {
    case USyncProtocol::Contact: {
      if (u.phone) return node("contact", {}, Bytes(u.phone->begin(), u.phone->end()));
      if (u.username) {
        std::map<std::string, std::string> a{{"username", *u.username}};
        if (u.usernameKey) a["pin"] = *u.usernameKey;
        if (u.lid) a["lid"] = *u.lid;
        return node("contact", std::move(a));
      }
      if (u.type) return node("contact", {{"type", *u.type}});
      return node("contact");
    }
    case USyncProtocol::Bot:
      return node("bot", {}, std::vector<BinaryNode>{node("profile", {{"persona_id", u.personaId.value_or("")}})});
    case USyncProtocol::Lid:
      if (u.lid) return node("lid", {{"jid", *u.lid}});
      return std::nullopt;
    default: return std::nullopt;  // devices/status/disappearing/username: no per-user element
  }
}

std::optional<std::string> contentString(const BinaryNode& n) {
  if (auto* s = std::get_if<std::string>(&n.content)) return *s;
  if (auto* b = std::get_if<Bytes>(&n.content)) return std::string(b->begin(), b->end());
  return std::nullopt;
}

ParsedDeviceInfo parseDevices(const BinaryNode& n) {
  binary::assertNodeErrorFree(n);
  ParsedDeviceInfo info;
  if (const BinaryNode* list = binary::getChild(n, "device-list")) {
    for (const BinaryNode& d : binary::getAllChildren(*list)) {
      if (d.tag != "device") continue;
      info.deviceList.push_back({static_cast<uint32_t>(num(attrOr(d, "id"))),
                                 static_cast<uint32_t>(num(attrOr(d, "key-index"))), attrOr(d, "is_hosted") == "true"});
    }
  }
  if (const BinaryNode* k = binary::getChild(n, "key-index-list")) {
    KeyIndexData kd;
    kd.timestamp = num(attrOr(*k, "ts"));
    if (auto* b = std::get_if<Bytes>(&k->content)) kd.signedKeyIndex = *b;
    if (auto e = attr(*k, "expected_ts")) kd.expectedTimestamp = num(*e);
    info.keyIndex = kd;
  }
  return info;
}

StatusData parseStatus(const BinaryNode& n) {
  binary::assertNodeErrorFree(n);
  StatusData s;
  s.setAt = num(attrOr(n, "t", "0"));
  auto text = contentString(n);
  if (!text || text->empty()) {
    if (num(attrOr(n, "code")) == 401) s.status = "";  // hidden by privacy settings
  } else {
    s.status = *text;
  }
  return s;
}

BotProfileInfo parseBot(const BinaryNode& n) {
  BotProfileInfo b;
  const BinaryNode* bot = binary::getChild(n, "bot");
  const BinaryNode* profile = bot ? binary::getChild(*bot, "profile") : nullptr;
  b.jid = attrOr(n, "jid");
  if (!profile) return b;
  auto str = [](const BinaryNode* p, const char* tag) {
    return p ? binary::getChildString(*p, tag).value_or("") : std::string();
  };
  const BinaryNode* commands = binary::getChild(*profile, "commands");
  const BinaryNode* prompts = binary::getChild(*profile, "prompts");
  b.isDefault = binary::getChild(*profile, "default") != nullptr;
  b.name = str(profile, "name");
  b.attributes = str(profile, "attributes");
  b.description = str(profile, "description");
  b.category = str(profile, "category");
  b.personaId = attrOr(*profile, "persona_id");
  b.commandsDescription = str(commands, "description");
  if (commands)
    for (const BinaryNode* c : binary::getChildren(*commands, "command"))
      b.commands.push_back({str(c, "name"), str(c, "description")});
  if (prompts)
    for (const BinaryNode* p : binary::getChildren(*prompts, "prompt"))
      b.prompts.push_back(str(p, "emoji") + " " + str(p, "text"));
  return b;
}

}  // namespace

const char* protocolName(USyncProtocol p) {
  switch (p) {
    case USyncProtocol::Contact: return "contact";
    case USyncProtocol::Devices: return "devices";
    case USyncProtocol::Status: return "status";
    case USyncProtocol::DisappearingMode: return "disappearing_mode";
    case USyncProtocol::Bot: return "bot";
    case USyncProtocol::Lid: return "lid";
    case USyncProtocol::Username: return "username";
    case USyncProtocol::Business: return "business";
  }
  return "";
}

BinaryNode USyncQuery::toNode(const std::string& sid) const {
  if (protocols.empty()) throw WaError("USyncQuery must have at least one protocol");
  std::vector<BinaryNode> userNodes;
  for (const USyncUser& u : users) {
    std::map<std::string, std::string> attrs;
    if (!u.phone && u.id) attrs["jid"] = *u.id;
    std::vector<BinaryNode> content;
    for (USyncProtocol p : protocols)
      if (auto e = userElement(p, u)) content.push_back(std::move(*e));
    userNodes.push_back(node("user", std::move(attrs), std::move(content)));
  }
  std::vector<BinaryNode> queryContent;
  for (USyncProtocol p : protocols) queryContent.push_back(queryElement(p));
  return node("iq", {{"to", binary::kSWhatsAppNet}, {"type", "get"}, {"xmlns", "usync"}},
              std::vector<BinaryNode>{
                  node("usync", {{"context", context}, {"mode", mode}, {"sid", sid}, {"last", "true"}, {"index", "0"}},
                       std::vector<BinaryNode>{node("query", {}, std::move(queryContent)),
                                               node("list", {}, std::move(userNodes))})});
}

std::optional<USyncQueryResult> USyncQuery::parseResult(const BinaryNode& result) const {
  if (attrOr(result, "type") != "result") return std::nullopt;
  USyncQueryResult out;
  const BinaryNode* usync = binary::getChild(result, "usync");
  const BinaryNode* list = usync ? binary::getChild(*usync, "list") : nullptr;
  if (!list) return out;
  auto enabled = [&](USyncProtocol p) { return std::find(protocols.begin(), protocols.end(), p) != protocols.end(); };
  for (const BinaryNode& user : binary::getAllChildren(*list)) {
    auto id = attr(user, "jid");
    if (!id) continue;
    USyncResultItem item;
    item.id = *id;
    for (const BinaryNode& c : binary::getAllChildren(user)) {
      if (c.tag == "contact" && enabled(USyncProtocol::Contact)) {
        binary::assertNodeErrorFree(c);
        item.contact = attrOr(c, "type") == "in";
      } else if (c.tag == "devices" && enabled(USyncProtocol::Devices)) {
        item.devices = parseDevices(c);
      } else if (c.tag == "status" && enabled(USyncProtocol::Status)) {
        item.status = parseStatus(c);
      } else if (c.tag == "disappearing_mode" && enabled(USyncProtocol::DisappearingMode)) {
        binary::assertNodeErrorFree(c);
        item.disappearingMode = DisappearingModeData{num(attrOr(c, "duration")), num(attrOr(c, "t", "0"))};
      } else if (c.tag == "bot" && enabled(USyncProtocol::Bot)) {
        item.bot = parseBot(c);
      } else if (c.tag == "lid" && enabled(USyncProtocol::Lid)) {
        if (auto v = attr(c, "val")) item.lid = *v;
      } else if (c.tag == "username" && enabled(USyncProtocol::Username)) {
        binary::assertNodeErrorFree(c);
        if (auto* s = std::get_if<std::string>(&c.content)) item.username = *s;
      } else if (c.tag == "business" && enabled(USyncProtocol::Business)) {
        // As decodeMessageNode reads a message's <verified_name>: a certificate whose details name it.
        const BinaryNode* v = binary::getChild(c, "verified_name");
        const Bytes* cert = v ? std::get_if<Bytes>(&v->content) : nullptr;
        proto::VerifiedNameCertificate parsed;
        proto::VerifiedNameCertificate_Details details;
        if (cert && parsed.ParseFromArray(cert->data(), static_cast<int>(cert->size())) &&
            details.ParseFromString(parsed.details()) && !details.verifiedname().empty())
          item.verifiedName = details.verifiedname();
      }
    }
    out.list.push_back(std::move(item));
  }
  return out;
}

}  // namespace wa::socket
