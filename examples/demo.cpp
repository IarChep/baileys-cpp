// The all-round demo (formerly src/main.cpp): prints messages, calls, history
// sync, chat and presence events; optional echo, media download and group list.
//
//   ./demo [--echo] [--download] [--groups] [--pair PHONE] [--auth DIR]
#include <filesystem>
#include <fstream>
#include <iostream>

#include "common/example.h"

int main(int argc, char** argv) {
  const auto opts = example::parseArgs(argc, argv,
                                       "usage: demo [--echo] [--download] [--groups]\n"
                                       "  --echo      answer every new message with the same message\n"
                                       "  --download  save incoming media to media/\n"
                                       "  --groups    list the groups and communities once connected");
  bool echo = false, download = false, groups = false;
  for (const auto& a : opts.args) {
    echo |= a == "--echo";
    download |= a == "--download";
    groups |= a == "--groups";
  }

  example::Hooks hooks;
  hooks.setup = [&](example::Socket& sock) {
    sock.ev.on<wa::MessagesUpsert>([&sock, echo, download](const wa::MessagesUpsert& u) {
      for (const wa::WAMessage& m : u.messages) {
        std::cout << "[" << u.type << "] " << m.key.remoteJid << " " << example::senderOf(m)
                  << (m.info.pushname().empty() ? "" : " (" + m.info.pushname() + ")") << ": " << example::describe(m)
                  << "\n";
        if (u.type != "notify" || !m.hasMessage()) continue;
        if (download && wa::utils::getMediaContent(m.message())) {
          try {
            const wa::Bytes data = sock.downloadMediaMessage(m);
            std::filesystem::create_directories("media");
            const std::string ext =
                wa::utils::extensionForMediaMessage(*wa::utils::normalizeMessageContent(&m.message()));
            const std::string path = "media/" + m.key.id + (ext.empty() ? "" : "." + ext);
            std::ofstream(path, std::ios::binary)
                .write(reinterpret_cast<const char*>(data.data()), std::streamsize(data.size()));
            std::cout << "  saved " << data.size() << " bytes -> " << path << "\n";
          } catch (const std::exception& e) {
            std::cout << "  download failed: " << e.what() << "\n";
          }
        }
        const std::string& chat = m.key.remoteJid;
        if (echo && !m.key.fromMe && !wa::binary::isJidStatusBroadcast(chat) && !wa::binary::isJidNewsletter(chat)) {
          if (auto copy = wa::utils::resendableContent(m)) {
            wa::utils::AnyMessageContent reply;
            reply.raw = *copy;
            try {
              sock.sendMessage(chat, reply);
            } catch (const std::exception& e) {
              std::cout << "  echo failed: " << e.what() << "\n";
            }
          }
        }
      }
    });
    sock.ev.on<wa::CallUpdate>([](const wa::CallUpdate& u) {
      for (const auto& c : u.calls) std::cout << "call " << c.status << " from " << c.from << "\n";
    });
    sock.ev.on<wa::MessagingHistorySet>([](const wa::MessagingHistorySet& h) {
      std::cout << "history sync (type " << h.syncType.value_or(-1) << "): " << h.chats.size() << " chats, "
                << h.contacts.size() << " contacts, " << h.messages.size() << " messages\n";
    });
    sock.ev.on<wa::ChatsUpdate>([](const wa::ChatsUpdate& u) {
      for (const auto& c : u.updates) {
        std::cout << "chat update " << c.id();
        if (c.has_archived()) std::cout << " archived=" << c.archived();
        if (c.has_muteendtime()) std::cout << " muteEnd=" << c.muteendtime();
        if (c.has_pinned()) std::cout << " pinned=" << c.pinned();
        if (c.has_unreadcount()) std::cout << " unread=" << static_cast<int32_t>(c.unreadcount());
        std::cout << "\n";
      }
    });
    sock.ev.on<wa::PresenceUpdate>([](const wa::PresenceUpdate& p) {
      for (const auto& [who, d] : p.presences) std::cout << "presence " << who << ": " << d.lastKnownPresence << "\n";
    });
  };
  if (groups)
    hooks.onOpen = [](example::Socket& sock) {
      for (const auto& [jid, g] : sock.groupFetchAllParticipating())
        std::cout << "group " << jid << " \"" << g.subject.value_or("") << "\" (" << g.size.value_or(0)
                  << " members)\n";
    };
  return example::run(opts, example::makeConfig(), hooks);
}
