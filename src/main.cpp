#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <thread>

#include "auth/creds.h"
#include "config.h"
#include "socket/socket.h"
#include "socket/version.h"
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
  const std::string credsPath = argc > 1 ? argv[1] : "creds.json";
  wa::auth::Config cfg;

  if (!std::getenv("WA_INTEGRATION")) {
    std::cout << "baileys_cpp: set WA_INTEGRATION=1 to connect to WhatsApp.\n"
                 "usage: WA_INTEGRATION=1 baileys_cpp [creds.json]\n";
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
  std::optional<wa::auth::AuthCreds> loaded = wa::auth::loadCreds(credsPath);
  wa::auth::AuthCreds creds = loaded ? std::move(*loaded) : wa::auth::initAuthCreds();

  int failures = 0;
  while (true) {
    bool opened = false;
    wa::socket::WASocket sock(creds, credsPath, cfg);

    sock.onConnectionUpdate = [&opened](const wa::socket::ConnectionUpdate& u) {
      if (u.qr) {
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
    };
    sock.onCredsUpdate = [](const wa::auth::AuthCreds&) { std::cout << "creds saved\n"; };

    sock.connect();
    wa::socket::NextAction next = sock.waitForClose();
    creds = sock.creds();  // carry post-pairing creds into a reconnect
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
      std::cout << "logged out: delete " << credsPath << " and run again to pair.\n";
    else if (reason == 405)
      std::cout << "WhatsApp rejected client version; update kDefaultWaVersion.\n";
    return 1;
  }
}
