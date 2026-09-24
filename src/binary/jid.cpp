#include "binary/jid.h"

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
      r.device = std::stoi(dev);
      r.hasDevice = true;
    }
  }

  // split userAgent on first '_' -> user, agent
  std::string_view user = userAgent;
  auto us = userAgent.find('_');
  if (us != std::string_view::npos) {
    user = userAgent.substr(0, us);
    r.agent = std::stoi(std::string(userAgent.substr(us + 1)));
  }
  r.user = std::string(user);

  if (r.server == "lid") {
    r.domainType = LID;
  } else if (r.server == "hosted") {
    r.domainType = HOSTED;
  } else if (r.server == "hosted.lid") {
    r.domainType = HOSTED_LID;
  } else if (r.agent) {
    r.domainType = r.agent;
  }
  return r;
}

std::string serverFromDomainType(int domainType) {
  switch (domainType) {
    case LID: return "lid";
    case HOSTED: return "hosted";
    case HOSTED_LID: return "hosted.lid";
    default: return "s.whatsapp.net";
  }
}

}  // namespace wa::binary
