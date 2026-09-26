// Group administration from the command line.
//
//   ./group_manager list
//   ./group_manager info GROUP
//   ./group_manager create "Subject" PHONE...
//   ./group_manager add|remove|promote|demote GROUP PHONE...
//   ./group_manager subject GROUP "New subject"
//   ./group_manager description GROUP "Text"
//   ./group_manager invite GROUP            (prints the invite link)
//   ./group_manager revoke GROUP            (new invite link)
//   ./group_manager join CODE_OR_LINK
//   ./group_manager announce|open|lock|unlock GROUP
//   ./group_manager requests GROUP          (pending join requests)
//   ./group_manager leave GROUP
// GROUP is "1203...@g.us" (or just the digits).
#include <iostream>

#include "common/example.h"

namespace {

std::string groupJid(const std::string& g) { return g.find('@') == std::string::npos ? g + "@g.us" : g; }

void printGroup(const wa::GroupMetadata& g) {
  std::cout << g.id << "  \"" << g.subject.value_or("") << "\"\n"
            << "  owner: " << g.owner.value_or("?") << ", created " << g.creation.value_or(0) << "\n";
  if (g.desc) std::cout << "  description: " << *g.desc << "\n";
  std::cout << "  settings: " << (g.announce.value_or(false) ? "admins-only messages" : "everyone can send") << ", "
            << (g.restrict.value_or(false) ? "admins edit info" : "everyone edits info")
            << (g.ephemeralDuration ? ", disappearing " + std::to_string(*g.ephemeralDuration) + " s" : "") << "\n";
  std::cout << "  " << g.participants.size() << " participants:\n";
  for (const auto& p : g.participants)
    std::cout << "    " << p.id << (p.admin ? " (" + *p.admin + ")" : "") << (p.phoneNumber ? " " + *p.phoneNumber : "")
              << "\n";
}

int command(example::Socket& sock, const std::vector<std::string>& a) {
  auto arg = [&](size_t i) { return i < a.size() ? a[i] : std::string(); };
  std::vector<std::string> people;
  for (size_t i = 2; i < a.size(); ++i) people.push_back(example::toJid(a[i]));
  const std::string cmd = arg(0);

  if (cmd == "list") {
    for (const auto& [jid, g] : sock.groupFetchAllParticipating())
      std::cout << jid << "  \"" << g.subject.value_or("") << "\"  " << g.participants.size() << " members"
                << (g.isCommunity.value_or(false) ? " [community]" : "") << "\n";
  } else if (cmd == "info") {
    printGroup(sock.groupMetadata(groupJid(arg(1))));
  } else if (cmd == "create") {
    std::vector<std::string> members;
    for (size_t i = 2; i < a.size(); ++i) members.push_back(example::toJid(a[i]));
    printGroup(sock.groupCreate(arg(1), members));
  } else if (cmd == "add" || cmd == "remove" || cmd == "promote" || cmd == "demote") {
    for (const auto& r : sock.groupParticipantsUpdate(groupJid(arg(1)), people, cmd))
      std::cout << r.jid << ": " << (r.status == "200" ? "ok" : "error " + r.status) << "\n";
  } else if (cmd == "subject") {
    sock.groupUpdateSubject(groupJid(arg(1)), arg(2));
  } else if (cmd == "description") {
    sock.groupUpdateDescription(groupJid(arg(1)), arg(2).empty() ? std::nullopt : std::optional(arg(2)));
  } else if (cmd == "invite" || cmd == "revoke") {
    const auto code =
        cmd == "invite" ? sock.groupInviteCode(groupJid(arg(1))) : sock.groupRevokeInvite(groupJid(arg(1)));
    std::cout << "https://chat.whatsapp.com/" << code.value_or("?") << "\n";
  } else if (cmd == "join") {
    std::string code = arg(1);
    code = code.substr(code.rfind('/') + 1);
    std::cout << "joined " << sock.groupAcceptInvite(code).value_or("?") << "\n";
  } else if (cmd == "announce" || cmd == "open" || cmd == "lock" || cmd == "unlock") {
    const std::string setting = cmd == "announce" ? "announcement"
                                : cmd == "open"   ? "not_announcement"
                                : cmd == "lock"   ? "locked"
                                                  : "unlocked";
    sock.groupSettingUpdate(groupJid(arg(1)), setting);
  } else if (cmd == "requests") {
    for (const auto& r : sock.groupRequestParticipantsList(groupJid(arg(1)))) {
      for (const auto& [k, v] : r) std::cout << k << "=" << v << " ";
      std::cout << "\n";
    }
  } else if (cmd == "leave") {
    sock.groupLeave(groupJid(arg(1)));
  } else {
    std::cerr << "unknown command (see --help)\n";
    return 2;
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  const auto opts = example::parseArgs(
      argc, argv,
      "usage: group_manager list | info G | create SUBJECT PHONE... | add|remove|promote|demote G PHONE... |\n"
      "       subject G TEXT | description G TEXT | invite G | revoke G | join CODE |\n"
      "       announce|open|lock|unlock G | requests G | leave G");
  if (opts.args.empty()) {
    std::cerr << "usage: group_manager COMMAND ... (--help)\n";
    return 2;
  }
  int result = 1;
  auto cfg = example::makeConfig();
  cfg.markOnlineOnConnect = false;
  example::Hooks hooks;
  hooks.onOpen = [&](example::Socket& sock) {
    try {
      result = command(sock, opts.args);
      if (result == 0) std::cout << "done\n";
    } catch (const wa::WaError& e) {
      std::cout << "failed: " << e.what() << " (" << e.statusCode << ")\n";
    }
    example::stop();
  };
  const int rc = example::run(opts, cfg, hooks);
  return rc ? rc : result;
}
