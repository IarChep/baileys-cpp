#pragma once
#include <string>
#include <string_view>

namespace wa::binary {

struct FullJid {
  std::string user;
  std::string server;
  int device = 0;
  int agent = 0;
};

constexpr const char* S_WHATSAPP_NET = "@s.whatsapp.net";

std::string jidEncode(std::string_view user, std::string_view server, int device = 0, int agent = 0);
FullJid jidDecode(std::string_view jid);

}  // namespace wa::binary
