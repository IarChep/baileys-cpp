// WhatsApp channels (newsletters).
//
//   ./channels info INVITE_LINK_OR_CODE      metadata of a channel
//   ./channels follow INVITE_LINK_OR_CODE    follow it
//   ./channels unfollow CHANNEL_JID
//   ./channels messages CHANNEL_JID [COUNT]  latest posts (raw stanza)
//   ./channels react CHANNEL_JID SERVER_ID EMOJI
//   ./channels create "Name" ["Description"]
#include <iostream>

#include "common/example.h"

namespace {

std::string inviteCode(const std::string& s) { return s.substr(s.rfind('/') + 1); }

void print(const wa::NewsletterMetadata& m) {
  std::cout << m.id << "  \"" << m.name << "\"\n";
  if (m.description) std::cout << "  " << *m.description << "\n";
  std::cout << "  subscribers: " << m.subscribers.value_or(0) << ", " << m.verification.value_or("UNVERIFIED")
            << ", invite: https://whatsapp.com/channel/" << m.invite.value_or("?") << "\n";
  if (m.role) std::cout << "  you: " << *m.role << (m.muteState ? ", mute " + *m.muteState : "") << "\n";
}

int command(example::Socket& sock, const std::vector<std::string>& a) {
  auto arg = [&](size_t i) { return i < a.size() ? a[i] : std::string(); };
  const std::string cmd = arg(0);
  if (cmd == "info" || cmd == "follow") {
    const auto meta = sock.newsletterMetadata("invite", inviteCode(arg(1)));
    if (!meta) {
      std::cout << "no such channel\n";
      return 1;
    }
    print(*meta);
    if (cmd == "follow") {
      sock.newsletterFollow(meta->id);
      std::cout << "following\n";
    }
  } else if (cmd == "unfollow") {
    sock.newsletterUnfollow(arg(1));
  } else if (cmd == "messages") {
    const int count = arg(2).empty() ? 10 : std::stoi(arg(2));
    std::cout << wa::binary::toString(sock.newsletterFetchMessages(arg(1), count)) << "\n";
  } else if (cmd == "react") {
    sock.newsletterReactMessage(arg(1), arg(2), arg(3));
  } else if (cmd == "create") {
    print(sock.newsletterCreate(arg(1), arg(2).empty() ? std::nullopt : std::optional(arg(2))));
  } else {
    std::cerr << "unknown command (see --help)\n";
    return 2;
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  const auto opts = example::parseArgs(argc, argv,
                                       "usage: channels info LINK | follow LINK | unfollow JID | messages JID [N] |\n"
                                       "       react JID SERVER_ID EMOJI | create NAME [DESCRIPTION]");
  if (opts.args.empty()) {
    std::cerr << "usage: channels COMMAND ... (--help)\n";
    return 2;
  }
  int result = 1;
  auto cfg = example::makeConfig();
  cfg.markOnlineOnConnect = false;
  example::Hooks hooks;
  hooks.onOpen = [&](example::Socket& sock) {
    try {
      result = command(sock, opts.args);
    } catch (const wa::WaError& e) {
      std::cout << "failed: " << e.what() << " (" << e.statusCode << ")\n";
    }
    example::stop();
  };
  const int rc = example::run(opts, cfg, hooks);
  return rc ? rc : result;
}
