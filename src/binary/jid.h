#pragma once
#include <string>
#include <string_view>

namespace wa::binary {

// jid-utils.ts WAJIDDomains — the domain byte of an AD_JID on the wire.
enum WAJIDDomains : int {
  WHATSAPP = 0,
  LID = 1,
  HOSTED = 128,
  HOSTED_LID = 129,
};

struct FullJid {
  std::string user;
  std::string server;
  int device = 0;
  int agent = 0;
  // TS `device` is optional: "123:0@s.whatsapp.net" has a device, "123@..." has
  // none. The encoder picks AD_JID vs JID_PAIR on presence, not on value.
  bool hasDevice = false;
  int domainType = WHATSAPP;
};

constexpr const char* S_WHATSAPP_NET = "@s.whatsapp.net";

std::string jidEncode(std::string_view user, std::string_view server, int device = 0, int agent = 0);
FullJid jidDecode(std::string_view jid);

// jid-utils.ts getServerFromDomainType (AD_JID domain byte -> server).
std::string serverFromDomainType(int domainType);

}  // namespace wa::binary
