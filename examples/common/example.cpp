#include "example.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <thread>

#include "qrcodegen.hpp"

namespace example {

namespace {
std::atomic<bool> gStop{false};
std::atomic<bool> gInterrupted{false};
std::mutex gSockMtx;
Socket* gSock = nullptr;
std::vector<std::thread>* gTasks = nullptr;  // the current connection's threads (under gSockMtx)

void onSignal(int) { gInterrupted = true; }

void endCurrent() {
  std::lock_guard<std::mutex> lk(gSockMtx);
  if (gSock) gSock->end(wa::socket::kConnectionClosed, "stopped", wa::socket::NextAction::Exit);
}
std::string gProxy;  // --proxy, applied by makeConfig()
}  // namespace

Options parseArgs(int argc, char** argv, const std::string& usage) {
  Options o;
  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--help" || a == "-h") {
      std::cout << usage << "\n\ncommon flags:\n"
                << "  --auth DIR     auth folder (default auth_info/, Baileys' multi-file format)\n"
                << "  --pair PHONE   log in with a pairing code instead of the QR\n"
                << "  --proxy URL    connect through a proxy: http://, https://, socks5://,\n"
                << "                 socks5h://, socks4a:// (user:pass@host:port)\n"
                << "  --verbose      protocol logs (WA_LOG_LEVEL=debug)\n";
      std::exit(0);
    } else if (a == "--auth" && i + 1 < argc) {
      o.authFolder = argv[++i];
    } else if (a == "--pair" && i + 1 < argc) {
      for (const char* p = argv[++i]; *p; ++p)
        if (*p >= '0' && *p <= '9') o.pairPhone += *p;
    } else if (a == "--proxy" && i + 1 < argc) {
      o.proxy = gProxy = argv[++i];
    } else if (a == "--verbose" || a == "--debug") {
      wa::log::setLevel(wa::log::Level::Debug);
    } else {
      o.args.push_back(a);
    }
  }
  return o;
}

wa::auth::Config makeConfig() {
  wa::auth::Config cfg;
  cfg.tlsCaFile = wa::socket::resolveTlsCaFile(cfg.tlsCaFile);
  cfg.agent = cfg.fetchAgent = gProxy;  // WebSocket and HTTP through the same proxy
  if (auto v = wa::socket::fetchLatestWaWebVersion(cfg.tlsCaFile, 10, gProxy)) cfg.version = *v;
  else std::cerr << "could not fetch the WA Web version, using the bundled one\n";
  return cfg;
}

void printQr(const std::string& data) {
  using qrcodegen::QrCode;
  const QrCode qr = QrCode::encodeText(data.c_str(), QrCode::Ecc::MEDIUM);
  const int n = qr.getSize(), border = 2;
  auto dark = [&](int x, int y) { return x >= 0 && y >= 0 && x < n && y < n && qr.getModule(x, y); };
  for (int y = -border; y < n + border; y += 2) {  // two module rows per line
    std::string line;
    for (int x = -border; x < n + border; ++x) {
      const bool top = dark(x, y), bottom = dark(x, y + 1);
      line += top && bottom ? "\xE2\x96\x88" : top ? "\xE2\x96\x80" : bottom ? "\xE2\x96\x84" : " ";
    }
    std::cout << line << "\n";
  }
  std::cout << std::flush;
}

std::string toJid(const std::string& s) {
  if (s.find('@') != std::string::npos) return s;
  std::string digits;
  for (char c : s)
    if (c >= '0' && c <= '9') digits += c;
  return digits + "@s.whatsapp.net";
}

std::string describe(const wa::WAMessage& m) {
  const proto::Message* c = wa::utils::normalizeMessageContent(m.hasMessage() ? &m.message() : nullptr);
  if (!c) return m.hasStub() ? "<stub " + std::to_string(m.info.messagestubtype()) + ">" : "<empty>";
  if (c->has_conversation()) return c->conversation();
  if (c->has_extendedtextmessage()) return c->extendedtextmessage().text();
  if (c->has_imagemessage() && !c->imagemessage().caption().empty()) return "[image] " + c->imagemessage().caption();
  if (c->has_videomessage() && !c->videomessage().caption().empty()) return "[video] " + c->videomessage().caption();
  return "<" + wa::utils::getContentType(c) + ">";
}

std::string senderOf(const wa::WAMessage& m) {
  if (m.key.fromMe) return "me";
  return m.key.participant.empty() ? m.key.remoteJid : m.key.participant;
}

void background(std::function<void()> task) {
  std::lock_guard<std::mutex> lk(gSockMtx);
  if (!gTasks) return;  // no connection: nothing to tie it to
  gTasks->emplace_back([task = std::move(task)] {
    try {
      task();
    } catch (const std::exception& e) {
      std::cout << "error: " << e.what() << "\n";
    }
  });
}

void stop() {
  gStop = true;
  endCurrent();
}

int run(const Options& opts, wa::auth::Config cfg, Hooks hooks) {
  std::cout << std::unitbuf;
  std::signal(SIGINT, onSignal);
  std::signal(SIGTERM, onSignal);
  std::thread watcher([] {  // Ctrl+C -> stop() (signal handlers may not touch the socket)
    while (!gStop) {
      if (gInterrupted) {
        std::cout << "\nstopping...\n";
        stop();
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  });

  wa::auth::MultiFileAuthState auth(opts.authFolder);
  int failures = 0, exitCode = 0;
  while (!gStop) {
    auto sock = wa::socket::makeWASocket(cfg, auth.state());
    bool reached = false, codeRequested = false;
    std::vector<std::thread> tasks;  // onOpen + background(), joined before the socket goes

    sock->ev.on<wa::socket::CredsUpdate>([&](const wa::socket::CredsUpdate&) { auth.saveCreds(); });
    sock->ev.on<wa::socket::ConnectionUpdate>([&](const wa::socket::ConnectionUpdate& u) {
      if (u.qr) {
        reached = true;
        if (!opts.pairPhone.empty()) {
          if (codeRequested) return;  // the code stays valid while the QR rotates
          codeRequested = true;
          try {
            const std::string code = sock->requestPairingCode(opts.pairPhone);
            std::cout << "\npairing code: " << code.substr(0, 4) << "-" << code.substr(4)
                      << "\n(phone: Linked devices > Link a device > Link with phone number instead)\n\n";
          } catch (const std::exception& e) {
            std::cout << "pairing code request failed: " << e.what() << "\n";
          }
        } else {
          std::cout << "\nscan with WhatsApp (Settings > Linked devices):\n\n";
          printQr(*u.qr);
        }
      }
      if (u.isNewLogin) std::cout << "paired\n";
      if (u.connection == "open") {
        reached = true;
        std::cout << "connected as " << (sock->user() ? sock->user()->id : "?") << "\n";
        if (hooks.onOpen) background([&sock, &hooks] { hooks.onOpen(*sock); });
      }
    });
    if (hooks.setup) hooks.setup(*sock);
    {
      std::lock_guard<std::mutex> lk(gSockMtx);
      gSock = sock.get();
      gTasks = &tasks;
    }
    if (gStop) endCurrent();  // stop() raced with the new socket
    sock->connect();
    const wa::socket::NextAction next = sock->waitForClose();
    std::vector<std::thread> finished;
    {
      std::lock_guard<std::mutex> lk(gSockMtx);
      gSock = nullptr;
      gTasks = nullptr;
      finished.swap(tasks);
    }
    for (auto& t : finished) t.join();  // their socket calls fail fast once it is closed
    if (hooks.teardown) hooks.teardown(*sock);
    const int reason = sock->lastDisconnectReason().value_or(0);
    if (gStop) break;
    if (next == wa::socket::NextAction::Reconnect) {
      // 515 right after pairing is expected; back off on repeated failures
      failures = (reached || reason == wa::socket::kRestartRequired) ? 0 : failures + 1;
      const int delayMs = failures == 0 ? 0 : std::min(30'000, 1'000 << std::min(failures, 5));
      if (reason != wa::socket::kRestartRequired) std::cout << "connection lost (" << reason << "), reconnecting...\n";
      std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
      continue;
    }
    if (reason == wa::socket::kLoggedOut) std::cout << "logged out: delete " << opts.authFolder << "/ and pair again\n";
    else if (reason == 405) std::cout << "WhatsApp rejected the client version\n";
    else std::cout << "connection closed (" << reason << ")\n";
    exitCode = 1;
    break;
  }
  gStop = true;
  watcher.join();
  return exitCode;
}

}  // namespace example
