// Echo bot: answers every new message (text, media, stickers, locations, ...)
// with a copy of itself, and marks it read first.
//
//   ./echo_bot [--pair PHONE] [--auth DIR]
#include <iostream>

#include "common/example.h"

int main(int argc, char** argv) {
  const auto opts = example::parseArgs(argc, argv, "usage: echo_bot");
  example::Hooks hooks;
  hooks.setup = [](example::Socket& sock) {
    sock.ev.on<wa::MessagesUpsert>([&sock](const wa::MessagesUpsert& u) {
      if (u.type != "notify") return;  // not history, not our own sends
      for (const wa::WAMessage& m : u.messages) {
        const std::string& chat = m.key.remoteJid;
        if (m.key.fromMe || wa::binary::isJidStatusBroadcast(chat) || wa::binary::isJidNewsletter(chat)) continue;
        auto copy = wa::utils::resendableContent(m);  // the content, without per-message secrets
        if (!copy) continue;
        try {
          sock.readMessages({m.key});
          wa::utils::AnyMessageContent reply;
          reply.raw = *copy;
          sock.sendMessage(chat, reply);
          std::cout << "echoed " << example::describe(m) << " -> " << chat << "\n";
        } catch (const std::exception& e) {
          std::cout << "echo failed: " << e.what() << "\n";
        }
      }
    });
  };
  return example::run(opts, example::makeConfig(), hooks);
}
