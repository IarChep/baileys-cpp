// Watches contacts: online / last seen / typing / recording, and whether
// they are on WhatsApp at all.
//
//   ./presence_watch PHONE_OR_JID...
#include <ctime>
#include <iostream>

#include "common/example.h"

int main(int argc, char** argv) {
  const auto opts = example::parseArgs(argc, argv, "usage: presence_watch PHONE_OR_JID...");
  if (opts.args.empty()) {
    std::cerr << "usage: presence_watch PHONE_OR_JID...\n";
    return 2;
  }
  std::vector<std::string> jids;
  for (const auto& a : opts.args) jids.push_back(example::toJid(a));

  example::Hooks hooks;
  hooks.setup = [](example::Socket& sock) {
    sock.ev.on<wa::PresenceUpdate>([](const wa::PresenceUpdate& p) {
      for (const auto& [who, d] : p.presences) {
        std::cout << who << ": " << d.lastKnownPresence;
        if (d.lastSeen) {
          const std::time_t t = *d.lastSeen;
          char buf[32];
          std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M", std::localtime(&t));
          std::cout << " (last seen " << buf << ")";
        }
        if (p.id != who) std::cout << " in " << p.id;
        std::cout << "\n";
      }
    });
  };
  hooks.onOpen = [&](example::Socket& sock) {
    for (const auto& r : sock.onWhatsApp(jids))
      std::cout << r.jid << (r.exists ? " is on WhatsApp" : " is NOT on WhatsApp") << "\n";
    for (const auto& s : sock.fetchStatus(jids))
      if (s.status && s.status->status) std::cout << s.id << " about: " << *s.status->status << "\n";
    // presence is only sent to us while we are "available"
    sock.sendPresenceUpdate("available");
    for (const auto& j : jids) sock.presenceSubscribe(j);
    std::cout << "watching " << jids.size() << " contact(s), Ctrl+C to stop\n";
  };
  return example::run(opts, example::makeConfig(), hooks);
}
