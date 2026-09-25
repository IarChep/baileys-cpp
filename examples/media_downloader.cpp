// Saves every incoming photo, video, voice note, document and sticker into
// OUT_DIR/<chat>/<message id>.<ext>, streaming (big files never sit in
// memory). Expired media is re-requested from the phone automatically.
//
//   ./media_downloader [OUT_DIR]      (default: media/)
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>

#include "common/example.h"

int main(int argc, char** argv) {
  const auto opts = example::parseArgs(argc, argv, "usage: media_downloader [OUT_DIR]");
  const std::filesystem::path out = opts.args.empty() ? "media" : opts.args[0];

  example::Hooks hooks;
  hooks.setup = [&](example::Socket& sock) {
    sock.ev.on<wa::MessagesUpsert>([&sock, out](const wa::MessagesUpsert& u) {
      if (u.type != "notify") return;
      for (const wa::WAMessage& m : u.messages) {
        if (!m.hasMessage()) continue;
        const auto media = wa::utils::getMediaContent(m.message());
        if (!media) continue;
        // downloads can be long: not on the event thread
        example::background([&sock, m, out, type = media->mediaType] {
          const proto::Message* content = wa::utils::normalizeMessageContent(&m.message());
          const std::string ext = wa::utils::extensionForMediaMessage(*content);
          std::string chat = m.key.remoteJid.substr(0, m.key.remoteJid.find('@'));
          const auto dir = out / chat;
          std::filesystem::create_directories(dir);
          const auto path = dir / (m.key.id + (ext.empty() ? "" : "." + ext));
          try {
            std::ofstream file(path, std::ios::binary);
            size_t total = 0;
            sock.downloadMediaMessage(m, [&](const uint8_t* data, size_t len) {
              file.write(reinterpret_cast<const char*>(data), std::streamsize(len));
              total += len;
            });
            std::cout << type << " from " << example::senderOf(m) << ": " << total << " bytes -> " << path.string()
                      << "\n";
          } catch (const std::exception& e) {
            std::filesystem::remove(path);
            std::cout << "download of " << m.key.id << " failed: " << e.what() << "\n";
          }
        });
      }
    });
  };
  std::cout << "saving media to " << out.string() << "/\n";
  return example::run(opts, example::makeConfig(), hooks);
}
