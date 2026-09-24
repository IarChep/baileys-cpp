#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <thread>

#include "auth/auth_state.h"
#include "binary/jid.h"
#include "config.h"
#include "socket/make_socket.h"
#include "socket/version.h"
#include "utils/generics.h"
#include "utils/media.h"
#include "socket/ws_client.h"
#include "qrcodegen.hpp"

namespace {

// Render a QR string to the terminal using half-block characters (two module
// rows per printed line) with a quiet border.
void printQr(const std::string& data) {
  using qrcodegen::QrCode;
  QrCode qr = QrCode::encodeText(data.c_str(), QrCode::Ecc::MEDIUM);
  const int n = qr.getSize();
  const int border = 2;
  auto dark = [&](int x, int y) {
    if (x < 0 || y < 0 || x >= n || y >= n) return false;  // quiet zone = light
    return qr.getModule(x, y);
  };
  // "▀" upper half block: fg=top module, bg=bottom module.
  for (int y = -border; y < n + border; y += 2) {
    std::string line;
    for (int x = -border; x < n + border; ++x) {
      bool top = dark(x, y);
      bool bottom = dark(x, y + 1);
      if (top && bottom) line += "\xE2\x96\x88";       // full block
      else if (top) line += "\xE2\x96\x80";            // upper half
      else if (bottom) line += "\xE2\x96\x84";          // lower half
      else line += " ";
    }
    std::cout << line << "\n";
  }
  std::cout << std::flush;
}

}  // namespace

int main(int argc, char** argv) {
  std::cout << std::unitbuf;  // progress lines show up immediately even when piped
  // Same layout as Baileys' useMultiFileAuthState('auth_info'): the folder can
  // be moved between Baileys and baileys-cpp.
  // usage: baileys_cpp [--echo] [auth-folder]
  bool echo = std::getenv("WA_ECHO") != nullptr;
  bool download = false;
  bool listGroups = false;
  std::string pairPhone;
  std::string authFolder = "auth_info";
  for (int i = 1; i < argc; i++) {
    const std::string arg = argv[i];
    if (arg == "--echo") echo = true;
    else if (arg == "--download") download = true;
    else if (arg == "--groups") listGroups = true;
    else if (arg == "--pair" && i + 1 < argc) {
      for (const char* p = argv[++i]; *p; ++p)
        if (*p >= '0' && *p <= '9') pairPhone += *p;  // "+7 900 ..." -> digits
    }
    else authFolder = arg;
  }
  wa::auth::Config cfg;

  if (!std::getenv("WA_INTEGRATION")) {
    std::cout << "baileys_cpp: set WA_INTEGRATION=1 to connect to WhatsApp.\n"
                 "usage: WA_INTEGRATION=1 baileys_cpp [--echo] [--download] [--groups] [--pair PHONE] [auth-folder]\n"
                 "  --echo      answer every new message with the same message (also WA_ECHO=1)\n"
                 "  --download  save incoming photos/videos/voice notes/documents/stickers to media/\n"
                 "  --groups    list the groups and communities we are in once connected\n"
                 "  --pair PHONE  link with a pairing code instead of the QR (PHONE: digits with country code)\n";
    return 0;
  }

  // WA rejects stale client versions (failure 405): use the live one if we can.
  try {
    cfg.tlsCaFile = wa::socket::resolveTlsCaFile(cfg.tlsCaFile);
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    return 1;
  }
  if (auto v = wa::socket::fetchLatestWaWebVersion(cfg.tlsCaFile)) {
    cfg.version = *v;
    std::cout << "using WA v" << (*v)[0] << "." << (*v)[1] << "." << (*v)[2] << " (latest)\n";
  } else {
    std::cout << "using WA v" << cfg.version[0] << "." << cfg.version[1] << "."
              << cfg.version[2] << " (bundled; could not fetch latest)\n";
  }

  // Reconnect loop lives on the main thread. Each iteration builds a fresh
  // WASocket so no callback ever tears down its own socket.
  wa::auth::MultiFileAuthState auth(authFolder);

  int failures = 0;
  while (true) {
    bool opened = false;
    auto sockPtr = wa::socket::makeWASocket(cfg, auth.state());
    auto& sock = *sockPtr;

    sock.ev.on<wa::socket::CredsUpdate>([&auth](const wa::socket::CredsUpdate&) { auth.saveCreds(); });
    bool codeRequested = false;
    sock.ev.on<wa::socket::ConnectionUpdate>([&opened, &sock, &pairPhone, &codeRequested](const wa::socket::ConnectionUpdate& u) {
      if (u.qr && !pairPhone.empty()) {
        opened = true;
        if (codeRequested) return;  // the code stays valid while the QR rotates
        codeRequested = true;
        try {
          const std::string code = sock.requestPairingCode(pairPhone);
          std::cout << "\nPairing code: " << code.substr(0, 4) << "-" << code.substr(4)
                    << "\nOn the phone: Settings > Linked devices > Link a device > Link with phone number instead\n\n";
        } catch (const std::exception& e) {
          std::cout << "pairing code request failed: " << e.what() << "\n";
        }
      } else if (u.qr) {
        std::cout << "\nScan this QR with WhatsApp (Settings > Linked Devices):\n\n";
        printQr(*u.qr);
        opened = true;  // reached the server; not a network failure
      }
      if (u.isNewLogin) std::cout << "pairing configured\n";
      if (u.connection) {
        std::cout << "connection: " << *u.connection;
        if (u.lastDisconnectReason) std::cout << " (reason " << *u.lastDisconnectReason << ")";
        if (u.error) std::cout << " - " << *u.error;
        std::cout << "\n";
        if (*u.connection == "open") {
          opened = true;
          std::cout << "connection open\n";
        }
      }
    });

    if (listGroups) {
      sock.ev.on<wa::socket::ConnectionUpdate>([&sock](const wa::socket::ConnectionUpdate& u) {
        if (u.connection != "open") return;
        try {
          for (const auto& [jid, g] : sock.groupFetchAllParticipating()) {
            std::cout << "group " << jid << " \"" << g.subject.value_or("") << "\" (" << g.size.value_or(0)
                      << " members" << (g.isCommunity.value_or(false) ? ", community" : "")
                      << (g.linkedParent ? ", in " + *g.linkedParent : "") << ")\n";
          }
          for (const auto& [jid, c] : sock.communityFetchAllParticipating())
            std::cout << "community " << jid << " \"" << c.subject.value_or("") << "\"\n";
        } catch (const std::exception& e) {
          std::cout << "listing groups failed: " << e.what() << "\n";
        }
      });
    }

    // Print incoming messages (Baileys example: sock.ev.on('messages.upsert', ...)).
    sock.ev.on<wa::MessagesUpsert>([&sock, echo, download](const wa::MessagesUpsert& u) {
      for (const wa::WAMessage& m : u.messages) {
        const std::string from = m.key.fromMe ? "me" : (m.key.participant.empty() ? m.key.remoteJid : m.key.participant);
        const proto::Message* content = wa::utils::normalizeMessageContent(m.hasMessage() ? &m.message() : nullptr);
        std::string text;
        if (content && content->has_conversation()) text = content->conversation();
        else if (content && content->has_extendedtextmessage()) text = content->extendedtextmessage().text();
        else if (m.hasStub()) text = "<stub " + std::to_string(m.info.messagestubtype()) + ">";
        else text = "<" + wa::utils::getContentType(content) + ">";
        std::cout << "[" << u.type << "] " << m.key.remoteJid << " " << from
                  << (m.info.pushname().empty() ? "" : " (" + m.info.pushname() + ")") << ": " << text << "\n";
        // --download: fetch + decrypt incoming media into media/<id>.<ext>
        if (download && u.type == "notify" && m.hasMessage()) {
          if (auto media = wa::utils::getMediaContent(m.message())) {
            try {
              const wa::Bytes data = sock.downloadMediaMessage(m);
              std::filesystem::create_directories("media");
              std::string ext = wa::utils::extensionForMediaMessage(*wa::utils::normalizeMessageContent(&m.message()));
              const std::string path = "media/" + m.key.id + (ext.empty() ? "" : "." + ext);
              std::ofstream(path, std::ios::binary)
                  .write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
              std::cout << "saved " << media->mediaType << " (" << data.size() << " bytes) -> " << path << "\n";
            } catch (const std::exception& e) {
              std::cout << "download failed: " << e.what() << "\n";
            }
          }
        }
        // --echo: answer every new message from someone else with the same
        // message (text, stickers, media, locations, ...). Status updates and
        // channels are left alone.
        const std::string& chat = m.key.remoteJid;
        if (echo && u.type == "notify" && !m.key.fromMe && !chat.empty() &&
            !wa::binary::isJidStatusBroadcast(chat) && !wa::binary::isJidNewsletter(chat)) {
          if (auto copy = wa::utils::resendableContent(m)) {
            try {
              wa::utils::AnyMessageContent reply;
              reply.raw = *copy;
              const wa::WAMessage sent = sock.sendMessage(chat, reply);
              std::cout << "echo -> " << chat << " (" << sent.key.id << ")\n";
            } catch (const std::exception& e) {
              std::cout << "echo to " << chat << " failed: " << e.what() << "\n";
            }
          }
        }
      }
    });
    sock.ev.on<wa::CallUpdate>([](const wa::CallUpdate& u) {
      for (const auto& c : u.calls) std::cout << "call " << c.status << " from " << c.from << "\n";
    });

    // History + app-state sync (Baileys example: messaging-history.set, chats.update).
    sock.ev.on<wa::MessagingHistorySet>([](const wa::MessagingHistorySet& h) {
      std::cout << "history sync (type " << h.syncType.value_or(-1);
      if (h.progress) std::cout << ", progress " << *h.progress << "%";
      std::cout << "): " << h.chats.size() << " chats, " << h.contacts.size() << " contacts, "
                << h.messages.size() << " messages\n";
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
    sock.ev.on<wa::ContactsUpsert>([](const wa::ContactsUpsert& u) {
      std::cout << "contacts upsert: " << u.contacts.size() << "\n";
    });
    sock.ev.on<wa::PresenceUpdate>([](const wa::PresenceUpdate& p) {
      for (const auto& [who, d] : p.presences) std::cout << "presence " << who << ": " << d.lastKnownPresence << "\n";
    });

    if (echo) std::cout << "echo bot: on\n";
    sock.connect();
    wa::socket::NextAction next = sock.waitForClose();
    const int reason = sock.lastDisconnectReason().value_or(0);

    if (next == wa::socket::NextAction::Reconnect) {
      // 515 after pairing is expected and immediate; back off on repeated failures.
      failures = (opened || reason == wa::socket::kRestartRequired) ? 0 : failures + 1;
      const int delayMs = failures == 0 ? 0 : std::min(30'000, 1'000 << std::min(failures, 5));
      std::cout << "reconnecting" << (delayMs ? " in " + std::to_string(delayMs / 1000) + "s" : "")
                << "...\n";
      std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
      continue;
    }

    if (reason == wa::socket::kLoggedOut)
      std::cout << "logged out: delete " << authFolder << "/ and run again to pair.\n";
    else if (reason == 405)
      std::cout << "WhatsApp rejected client version; update kDefaultWaVersion.\n";
    return 1;
  }
}
