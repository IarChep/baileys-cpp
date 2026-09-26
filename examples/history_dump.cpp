// Collects what WhatsApp syncs to a new device (history sync) and the events
// after it into JSON Lines files, one object per line:
//   OUT/chats.jsonl  OUT/contacts.jsonl  OUT/messages.jsonl
// Events come in consolidated batches (Baileys' ev.process), so a whole
// history chunk is one write. Pair a fresh auth folder to get the full sync.
//
//   ./history_dump [OUT_DIR]     (default: history/; Ctrl+C to stop)
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>

#include "common/example.h"
#include "json.h"

namespace {

struct Store {
  std::mutex mtx;
  std::ofstream chats, contacts, messages;
  size_t nChats = 0, nContacts = 0, nMessages = 0;

  explicit Store(const std::filesystem::path& dir) {
    std::filesystem::create_directories(dir);
    chats.open(dir / "chats.jsonl", std::ios::app);
    contacts.open(dir / "contacts.jsonl", std::ios::app);
    messages.open(dir / "messages.jsonl", std::ios::app);
  }
  void chat(const wa::Chat& c) {
    chats << wa::utils::protoToJson(c) << "\n";
    ++nChats;
  }
  void contact(const wa::Contact& c) {
    wa::json::Writer w;  // the library's JSON writer (yyjson)
    yyjson_mut_val* o = w.object();
    w.set(o, "id", w.str(c.id));
    if (c.name) w.set(o, "name", w.str(*c.name));
    if (c.notify) w.set(o, "notify", w.str(*c.notify));
    if (c.lid) w.set(o, "lid", w.str(*c.lid));
    if (c.phoneNumber) w.set(o, "phoneNumber", w.str(*c.phoneNumber));
    contacts << w.write(o) << "\n";
    ++nContacts;
  }
  void message(const wa::WAMessage& m) {
    messages << wa::utils::protoToJson(m.toProto()) << "\n";  // WebMessageInfo, as Baileys stores it
    ++nMessages;
  }
};

}  // namespace

int main(int argc, char** argv) {
  const auto opts = example::parseArgs(argc, argv, "usage: history_dump [OUT_DIR]");
  Store store(opts.args.empty() ? "history" : opts.args[0]);

  example::Hooks hooks;
  hooks.setup = [&](example::Socket& sock) {
    sock.eventBuffer().process([&](const wa::EventBatch& b) {
      std::lock_guard<std::mutex> lk(store.mtx);
      if (b.historySet) {
        for (const auto& c : b.historySet->chats) store.chat(c);
        for (const auto& c : b.historySet->contacts) store.contact(c);
        for (const auto& m : b.historySet->messages) store.message(m);
        std::cout << "history chunk (type " << b.historySet->syncType.value_or(-1)
                  << "): " << b.historySet->chats.size() << " chats, " << b.historySet->messages.size()
                  << " messages\n";
      }
      if (b.chatsUpsert)
        for (const auto& c : b.chatsUpsert->chats) store.chat(c);
      if (b.contactsUpsert)
        for (const auto& c : b.contactsUpsert->contacts) store.contact(c);
      if (b.messagesUpsert)
        for (const auto& m : b.messagesUpsert->messages) store.message(m);
      store.chats.flush();
      store.contacts.flush();
      store.messages.flush();
    });
  };
  const int rc = example::run(opts, example::makeConfig(), hooks);
  std::cout << "wrote " << store.nChats << " chats, " << store.nContacts << " contacts, " << store.nMessages
            << " messages\n";
  return rc;
}
