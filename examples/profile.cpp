// Your profile and privacy.
//
//   ./profile show                        name, about, picture, privacy settings
//   ./profile name "New name"
//   ./profile about "Busy"
//   ./profile picture photo.jpg           (cropped + resized to 640x640)
//   ./profile privacy CATEGORY VALUE      e.g. readreceipts none, last contacts,
//                                         online match_last_seen, groupadd contacts
//   ./profile picture-of PHONE_OR_JID     someone's picture URL
#include <iostream>

#include "common/example.h"

namespace {

int command(example::Socket& sock, const std::vector<std::string>& a) {
  auto arg = [&](size_t i) { return i < a.size() ? a[i] : std::string(); };
  const std::string me = wa::binary::jidNormalizedUser(sock.user()->id);
  const std::string cmd = arg(0);
  if (cmd == "show") {
    std::cout << "id: " << me << "\nname: " << sock.user()->name.value_or("?") << "\n";
    for (const auto& s : sock.fetchStatus({me}))
      if (s.status && s.status->status) std::cout << "about: " << *s.status->status << "\n";
    std::cout << "picture: " << sock.profilePictureUrl(me, "image").value_or("(none)") << "\nprivacy:\n";
    for (const auto& [k, v] : sock.fetchPrivacySettings(true)) std::cout << "  " << k << ": " << v << "\n";
  } else if (cmd == "name") {
    sock.updateProfileName(arg(1));
  } else if (cmd == "about") {
    sock.updateProfileStatus(arg(1));
  } else if (cmd == "picture") {
    sock.updateProfilePicture(me, wa::utils::MediaInput::fromFile(arg(1)));
  } else if (cmd == "privacy") {
    const std::string c = arg(1), v = arg(2);
    if (c == "readreceipts") sock.updateReadReceiptsPrivacy(v);
    else if (c == "last") sock.updateLastSeenPrivacy(v);
    else if (c == "online") sock.updateOnlinePrivacy(v);
    else if (c == "profile") sock.updateProfilePicturePrivacy(v);
    else if (c == "status") sock.updateStatusPrivacy(v);
    else if (c == "groupadd") sock.updateGroupsAddPrivacy(v);
    else if (c == "calladd") sock.updateCallPrivacy(v);
    else if (c == "messages") sock.updateMessagesPrivacy(v);
    else {
      std::cerr << "unknown privacy category\n";
      return 2;
    }
  } else if (cmd == "picture-of") {
    std::cout << sock.profilePictureUrl(example::toJid(arg(1)), "image").value_or("(none / hidden)") << "\n";
  } else {
    std::cerr << "unknown command (see --help)\n";
    return 2;
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  const auto opts = example::parseArgs(argc, argv,
                                       "usage: profile show | name TEXT | about TEXT | picture FILE |\n"
                                       "       privacy CATEGORY VALUE | picture-of PHONE_OR_JID");
  if (opts.args.empty()) {
    std::cerr << "usage: profile COMMAND ... (--help)\n";
    return 2;
  }
  int result = 1;
  auto cfg = example::makeConfig();
  cfg.markOnlineOnConnect = false;
  example::Hooks hooks;
  hooks.onOpen = [&](example::Socket& sock) {
    try {
      result = command(sock, opts.args);
      if (result == 0 && opts.args[0] != "show" && opts.args[0] != "picture-of") std::cout << "done\n";
    } catch (const wa::WaError& e) {
      std::cout << "failed: " << e.what() << " (" << e.statusCode << ")\n";
    }
    example::stop();
  };
  const int rc = example::run(opts, cfg, hooks);
  return rc ? rc : result;
}
