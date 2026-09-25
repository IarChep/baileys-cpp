// Chat modifications (synced to all your devices through app state).
//
//   ./chat_tools archive|unarchive CHAT
//   ./chat_tools pin|unpin CHAT
//   ./chat_tools mute CHAT HOURS | unmute CHAT
//   ./chat_tools read|unread CHAT
//   ./chat_tools block|unblock PHONE
//   ./chat_tools blocklist
//   ./chat_tools label CHAT LABEL_ID      (WhatsApp Business labels)
// CHAT is a phone number or a JID (groups: ...@g.us).
#include <chrono>
#include <iostream>

#include "common/example.h"

namespace {

int command(example::Socket& sock, const std::vector<std::string>& a) {
  auto arg = [&](size_t i) { return i < a.size() ? a[i] : std::string(); };
  const std::string cmd = arg(0);
  const std::string chat = arg(1).empty() ? "" : example::toJid(arg(1));
  wa::utils::ChatModification mod;
  if (cmd == "archive" || cmd == "unarchive") mod.archive = cmd == "archive";
  else if (cmd == "pin" || cmd == "unpin") mod.pin = cmd == "pin";
  else if (cmd == "read" || cmd == "unread") mod.markRead = cmd == "read";
  else if (cmd == "mute") {
    using namespace std::chrono;
    const auto until = system_clock::now() + hours(std::stoi(arg(2).empty() ? "8" : arg(2)));
    mod.mute = duration_cast<milliseconds>(until.time_since_epoch()).count();
  } else if (cmd == "unmute") mod.mute = 0;
  else if (cmd == "label") mod.addChatLabel = arg(2);
  else if (cmd == "block" || cmd == "unblock") {
    sock.updateBlockStatus(chat, cmd);
    return 0;
  } else if (cmd == "blocklist") {
    for (const auto& j : sock.fetchBlocklist()) std::cout << j << "\n";
    return 0;
  } else {
    std::cerr << "unknown command (see --help)\n";
    return 2;
  }
  // (an app with a message store passes the chat's newest messages in
  // mod.lastMessages for archive / read, as WhatsApp's own clients do)
  sock.chatModify(mod, chat);
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  const auto opts = example::parseArgs(argc, argv,
                                       "usage: chat_tools archive|unarchive|pin|unpin|read|unread CHAT |\n"
                                       "       mute CHAT HOURS | unmute CHAT | block|unblock PHONE | blocklist |\n"
                                       "       label CHAT LABEL_ID");
  if (opts.args.empty()) {
    std::cerr << "usage: chat_tools COMMAND ... (--help)\n";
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
