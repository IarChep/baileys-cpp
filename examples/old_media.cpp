// Downloads media from old chats. Their CDN links have usually expired:
// downloadMediaMessage notices (404/410, or the 403 a link gets once its `oe`
// has passed), asks the phone to upload the file again and downloads the new
// copy. The phone has to be online for that, and still have the file.
//
// Where the old messages come from:
//   - history sync: a freshly paired device gets months of chats (default);
//   - --from FILE: an archive written by history_dump (messages.jsonl);
//   - --older N: asks the phone for N (up to 50) messages older than the oldest
//     one known in --chat (on-demand history sync) and takes their media too.
//
//   ./old_media [--from history/messages.jsonl] [--chat JID] [--older N] [OUT_DIR]
//
// Files go to OUT_DIR/<chat>/<message id>.<ext> (default old_media/); ones
// already there are skipped, so an interrupted run can be resumed.
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <set>

#include "common/example.h"

namespace {

struct Settings {
  std::filesystem::path out = "old_media";
  std::string from;  // history_dump messages.jsonl
  std::string chat;  // only this chat ("" = all)
  int older = 0;     // on-demand history for `chat`
};

// Media messages waiting to be downloaded, one at a time: every expired file
// costs the phone an upload, so they are not fired off in parallel.
class Queue {
 public:
  explicit Queue(std::string chat) : chat_(std::move(chat)) {}

  // Takes the media messages among `messages`; remembers the oldest message
  // of the chat (the anchor for an on-demand history request).
  void add(const std::vector<wa::WAMessage>& messages) {
    std::lock_guard<std::mutex> lk(mtx_);
    for (const wa::WAMessage& m : messages) {
      if (!chat_.empty() && m.key.remoteJid != chat_) continue;
      const uint64_t ts = m.info.messagetimestamp();
      if (!chat_.empty() && ts && (!oldest_ || ts < oldest_->info.messagetimestamp())) oldest_ = m;
      if (!m.hasMessage() || !wa::utils::getMediaContent(m.message())) continue;
      if (!seen_.insert(m.key.remoteJid + "/" + m.key.id).second) continue;
      jobs_.push_back(m);
    }
    cv_.notify_all();
  }
  void putBack(const wa::WAMessage& m) {
    std::lock_guard<std::mutex> lk(mtx_);
    jobs_.push_front(m);
  }
  // The next message; waits for one, nullopt once `closing` is set.
  std::optional<wa::WAMessage> next(const std::atomic<bool>& closing) {
    std::unique_lock<std::mutex> lk(mtx_);
    while (jobs_.empty()) {
      if (closing) return std::nullopt;
      cv_.wait_for(lk, std::chrono::seconds(1));
    }
    wa::WAMessage m = std::move(jobs_.front());
    jobs_.pop_front();
    return m;
  }
  std::optional<wa::WAMessage> oldest() {
    std::lock_guard<std::mutex> lk(mtx_);
    return oldest_;
  }
  size_t pending() {
    std::lock_guard<std::mutex> lk(mtx_);
    return jobs_.size();
  }
  void wake() { cv_.notify_all(); }

 private:
  std::string chat_;
  std::mutex mtx_;
  std::condition_variable cv_;
  std::deque<wa::WAMessage> jobs_;
  std::set<std::string> seen_;
  std::optional<wa::WAMessage> oldest_;
};

struct Stats {
  std::atomic<int> saved{0}, skipped{0}, failed{0}, reuploaded{0};
  std::mutex mtx;
  std::set<std::string> phoneAnswered;  // re-upload requests the phone answered

  void answered(const std::string& id) {
    std::lock_guard<std::mutex> lk(mtx);
    phoneAnswered.insert(id);
  }
  bool wasReuploaded(const std::string& id) {
    std::lock_guard<std::mutex> lk(mtx);
    return phoneAnswered.count(id) > 0;
  }
};

// history_dump's messages.jsonl: one WebMessageInfo (protobufjs JSON) per line.
std::vector<wa::WAMessage> readArchive(const std::string& file) {
  std::ifstream in(file);
  if (!in) throw std::runtime_error("cannot open " + file);
  std::vector<wa::WAMessage> out;
  for (std::string line; std::getline(in, line);) {
    proto::WebMessageInfo info;
    if (!line.empty() && wa::utils::protoFromJson(line, &info))
      out.push_back(wa::WAMessage::fromProto(std::move(info)));
  }
  return out;
}

// Why a download failed, in words.
std::string reason(const wa::WaError& e) {
  switch (e.statusCode) {
    case 404: return "the phone no longer has it (deleted there, or never downloaded)";
    case 412: return "the phone answered under another key (media from before the chat moved to LID)";
    case 403: return "the CDN refused a link that has not expired";
    case 418: return "the phone could not re-upload it";
    case wa::socket::kTimedOut: return "the phone did not answer the re-upload request (offline?)";
    default: return e.what();
  }
}

// Downloads one message to OUT/<chat>/<id>.<ext>, through a .part file.
// Returns false when the connection went away and it should be tried again.
bool download(example::Socket& sock, const wa::WAMessage& m, const Settings& s, Stats& stats,
              const std::atomic<bool>& closing) {
  const proto::Message* content = wa::utils::normalizeMessageContent(&m.message());
  const std::string ext = wa::utils::extensionForMediaMessage(*content);
  const auto dir = s.out / m.key.remoteJid.substr(0, m.key.remoteJid.find('@'));
  const auto path = dir / (m.key.id + (ext.empty() ? "" : "." + ext));
  std::error_code ec;
  if (std::filesystem::file_size(path, ec) > 0 && !ec) {
    ++stats.skipped;
    return true;
  }
  std::filesystem::create_directories(dir);
  auto part = path;
  part += ".part";
  try {
    std::ofstream file(part, std::ios::binary | std::ios::trunc);
    size_t total = 0;
    // 404/410/expired 403 -> re-upload request -> the phone's new copy
    sock.downloadMediaMessage(m, [&](const uint8_t* data, size_t len) {
      file.write(reinterpret_cast<const char*>(data), std::streamsize(len));
      total += len;
    });
    file.close();
    std::filesystem::rename(part, path);
    ++stats.saved;
    const bool reuploaded = stats.wasReuploaded(m.key.id);
    if (reuploaded) ++stats.reuploaded;
    std::cout << "saved " << path.string() << " (" << total << " bytes, " << example::describe(m)
              << (reuploaded ? ", re-uploaded by the phone" : "") << ")\n";
    return true;
  } catch (const wa::WaError& e) {
    std::filesystem::remove(part, ec);
    if (closing) return false;  // the connection went away: again on the next one
    ++stats.failed;
    std::cout << "cannot get " << m.key.id << ": " << reason(e) << "\n";
  } catch (const std::exception& e) {
    std::filesystem::remove(part, ec);
    ++stats.failed;
    std::cout << "cannot get " << m.key.id << ": " << e.what() << "\n";
  }
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  const auto opts =
      example::parseArgs(argc, argv, "usage: old_media [--from FILE.jsonl] [--chat JID] [--older N] [OUT_DIR]");
  Settings s;
  for (size_t i = 0; i < opts.args.size(); ++i) {
    const std::string& a = opts.args[i];
    const bool hasValue = i + 1 < opts.args.size();
    if (a == "--from" && hasValue) s.from = opts.args[++i];
    else if (a == "--chat" && hasValue) s.chat = example::toJid(opts.args[++i]);
    else if (a == "--older" && hasValue) s.older = std::min(50, std::stoi(opts.args[++i]));  // 50 per request
    else s.out = a;
  }
  if (s.older > 0 && s.chat.empty()) {
    std::cout << "--older needs --chat\n";
    return 2;
  }

  Queue queue(s.chat);
  Stats stats;
  if (!s.from.empty()) {
    queue.add(readArchive(s.from));
    std::cout << "media messages in " << s.from << ": " << queue.pending() << "\n";
  }
  // Nothing more will come: an archive alone, without history requests.
  const bool finite = !s.from.empty() && s.older == 0;
  std::atomic<bool> closing{false};
  bool askedOlder = false;

  example::Hooks hooks;
  hooks.setup = [&](example::Socket& sock) {
    closing = false;
    // history sync chunks (a new device) and on-demand history answers
    sock.ev.on<wa::MessagingHistorySet>([&](const wa::MessagingHistorySet& h) {
      const size_t before = queue.pending();
      queue.add(h.messages);
      if (queue.pending() > before) std::cout << "history: " << queue.pending() - before << " more media messages\n";
    });
    // the phone's answer to a re-upload request; the MessagesUpdate that
    // follows carries the message with its new link, worth storing (it
    // expires too, but later)
    sock.ev.on<wa::MessagesMediaUpdate>([&](const wa::MessagesMediaUpdate& u) {
      for (const auto& x : u.items) stats.answered(x.key.id);
    });
    sock.ev.on<wa::socket::ConnectionUpdate>([&](const wa::socket::ConnectionUpdate& u) {
      if (u.connection == "close") {
        closing = true;
        queue.wake();
      }
    });
  };
  hooks.onOpen = [&](example::Socket& sock) {
    if (s.older > 0 && !askedOlder) {
      if (const auto anchor = queue.oldest()) {
        askedOlder = true;
        // the field is oldestMsgTimestampMs (Baileys' README passes seconds)
        const int64_t ts = static_cast<int64_t>(anchor->info.messagetimestamp()) * 1000;
        try {
          sock.fetchMessageHistory(s.older, anchor->key, ts);  // arrives as a MessagingHistorySet
          std::cout << "asked the phone for " << s.older << " messages before " << anchor->key.id << "\n";
        } catch (const std::exception& e) {
          std::cout << "history request failed: " << e.what() << "\n";
        }
      } else {
        std::cout << "--older: no message of " << s.chat << " known yet (use --from, or wait for history sync)\n";
      }
    }
    for (;;) {
      const auto m = queue.next(closing);
      if (!m) return;  // connection closing: onOpen runs again on the next one
      if (!download(sock, *m, s, stats, closing)) {
        queue.putBack(*m);
        return;
      }
      if (queue.pending() == 0) {
        std::cout << "done so far: " << stats.saved << " saved (" << stats.reuploaded << " re-uploaded by the phone), "
                  << stats.skipped << " already there, " << stats.failed << " failed\n";
        if (finite) example::stop();
      }
    }
  };
  if (finite && queue.pending() == 0) return 0;
  std::cout << "saving to " << s.out.string() << "/" << (finite ? "" : " (Ctrl+C to stop)") << "\n";
  return example::run(opts, example::makeConfig(), hooks);
}
