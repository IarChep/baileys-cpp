#pragma once
#include <string>
#include <string_view>

namespace wa::binary {

// jid-utils.ts WAJIDDomains — the domain byte of an AD_JID on the wire.
enum WAJIDDomains : int {
  kWhatsApp = 0,
  kLid = 1,
  kHosted = 128,
  kHostedLid = 129,
};

struct FullJid {
  std::string user;
  std::string server;
  int device = 0;
  int agent = 0;
  // TS `device` is optional: "123:0@s.whatsapp.net" has a device, "123@..." has
  // none. The encoder picks AD_JID vs JID_PAIR on presence, not on value.
  bool hasDevice = false;
  int domainType = kWhatsApp;
};

constexpr const char* kSWhatsAppNet = "@s.whatsapp.net";

[[nodiscard]] std::string jidEncode(std::string_view user, std::string_view server, int device = 0, int agent = 0);
[[nodiscard]] FullJid jidDecode(std::string_view jid);

// jid-utils.ts getServerFromDomainType (AD_JID domain byte -> server).
[[nodiscard]] std::string serverFromDomainType(int domainType);

// jid-utils.ts predicates and helpers.
[[nodiscard]] bool isPnUser(std::string_view jid);                 // @s.whatsapp.net
[[nodiscard]] bool isLidUser(std::string_view jid);                // @lid
[[nodiscard]] bool isHostedPnUser(std::string_view jid);           // @hosted
[[nodiscard]] bool isHostedLidUser(std::string_view jid);          // @hosted.lid
[[nodiscard]] bool isJidGroup(std::string_view jid) noexcept;      // @g.us
[[nodiscard]] bool isJidBroadcast(std::string_view jid) noexcept;  // @broadcast
[[nodiscard]] bool isJidStatusBroadcast(std::string_view jid) noexcept;
[[nodiscard]] bool isJidNewsletter(std::string_view jid) noexcept;  // @newsletter
[[nodiscard]] bool isJidMetaAI(std::string_view jid) noexcept;      // @bot
[[nodiscard]] bool areJidsSameUser(std::string_view a, std::string_view b);
// user@server without device/agent; c.us -> s.whatsapp.net. "" if not a JID.
[[nodiscard]] std::string jidNormalizedUser(std::string_view jid);
// Moves the device of `fromJid` onto `toJid`.
[[nodiscard]] std::string transferDevice(std::string_view fromJid, std::string_view toJid);

constexpr const char* kStoriesJid = "status@broadcast";
constexpr const char* kOfficialBizJid = "16505361212@c.us";
constexpr const char* kServerJid = "server@c.us";
constexpr const char* kPsaWid = "0@c.us";
constexpr const char* kMetaAiJid = "13135550002@c.us";

}  // namespace wa::binary
