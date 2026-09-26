#include "binary/jid.h"

#include "common.h"

namespace wa::binary {

// Ported from Baileys/src/WABinary/jid-utils.ts jidEncode.
std::string jidEncode(std::string_view user, std::string_view server, int device, int agent) {
  std::string out(user);
  if (agent) out += "_" + std::to_string(agent);
  if (device) out += ":" + std::to_string(device);
  out += "@";
  out.append(server);
  return out;
}

// Ported from Baileys/src/WABinary/jid-utils.ts jidDecode.
FullJid jidDecode(std::string_view jid) {
  FullJid r;
  auto sep = jid.find('@');
  if (sep == std::string_view::npos) return r;  // TS returns undefined; empty FullJid here

  r.server = std::string(jid.substr(sep + 1));
  std::string_view userCombined = jid.substr(0, sep);

  // split userCombined on first ':' -> userAgent, device
  std::string_view userAgent = userCombined;
  auto colon = userCombined.find(':');
  if (colon != std::string_view::npos) {
    userAgent = userCombined.substr(0, colon);
    std::string dev(userCombined.substr(colon + 1));
    if (!dev.empty()) {
      r.device = static_cast<int>(parseInt(dev).value_or(0));
      r.hasDevice = true;
    }
  }

  // split userAgent on first '_' -> user, agent
  std::string_view user = userAgent;
  auto us = userAgent.find('_');
  if (us != std::string_view::npos) {
    user = userAgent.substr(0, us);
    r.agent = static_cast<int>(parseInt(userAgent.substr(us + 1)).value_or(0));
  }
  r.user = std::string(user);

  if (r.server == "lid") {
    r.domainType = kLid;
  } else if (r.server == "hosted") {
    r.domainType = kHosted;
  } else if (r.server == "hosted.lid") {
    r.domainType = kHostedLid;
  } else if (r.agent) {
    r.domainType = r.agent;
  }
  return r;
}

std::string serverFromDomainType(int domainType) {
  switch (domainType) {
    case kLid: return "lid";
    case kHosted: return "hosted";
    case kHostedLid: return "hosted.lid";
    default: return "s.whatsapp.net";
  }
}

namespace {
bool endsWith(std::string_view s, std::string_view suffix) noexcept {
  return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}
}  // namespace

bool isPnUser(std::string_view jid) { return endsWith(jid, "@s.whatsapp.net"); }
bool isLidUser(std::string_view jid) { return endsWith(jid, "@lid"); }
bool isHostedPnUser(std::string_view jid) { return endsWith(jid, "@hosted"); }
bool isHostedLidUser(std::string_view jid) { return endsWith(jid, "@hosted.lid"); }
bool isJidGroup(std::string_view jid) noexcept { return endsWith(jid, "@g.us"); }
bool isJidBroadcast(std::string_view jid) noexcept { return endsWith(jid, "@broadcast"); }
bool isJidStatusBroadcast(std::string_view jid) noexcept { return jid == "status@broadcast"; }
bool isJidNewsletter(std::string_view jid) noexcept { return endsWith(jid, "@newsletter"); }
bool isJidMetaAI(std::string_view jid) noexcept { return endsWith(jid, "@bot"); }

bool areJidsSameUser(std::string_view a, std::string_view b) {
  return jidDecode(a).user == jidDecode(b).user;
}

std::string jidNormalizedUser(std::string_view jid) {
  FullJid d = jidDecode(jid);
  if (d.server.empty()) return "";
  return jidEncode(d.user, d.server == "c.us" ? "s.whatsapp.net" : d.server);
}

std::string transferDevice(std::string_view fromJid, std::string_view toJid) {
  FullJid from = jidDecode(fromJid), to = jidDecode(toJid);
  return jidEncode(to.user, to.server, from.device);
}

}  // namespace wa::binary
