#include <cstdlib>
#include <iostream>
#include <string>

#include "auth/creds.h"
#include "config.h"
#include "socket/socket.h"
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

int main() {
  const std::string credsPath = "creds.json";
  wa::auth::Config cfg;

  if (!std::getenv("WA_INTEGRATION")) {
    std::cout << "baileys_cpp: set WA_INTEGRATION=1 to connect to WhatsApp.\n";
    return 0;
  }

  // Reconnect loop lives on the main thread. Each iteration builds a fresh
  // WASocket so no callback ever tears down its own socket.
  wa::auth::AuthCreds creds =
      wa::auth::loadCreds(credsPath).value_or(wa::auth::initAuthCreds());

  while (true) {
    wa::socket::WASocket sock(creds, credsPath, cfg);

    sock.onConnectionUpdate = [](const wa::socket::ConnectionUpdate& u) {
      if (u.qr) {
        std::cout << "\nScan this QR with WhatsApp (Linked Devices):\n\n";
        printQr(*u.qr);
      }
      if (u.isNewLogin) std::cout << "pairing configured\n";
      if (u.connection) {
        std::cout << "connection: " << *u.connection;
        if (u.lastDisconnectReason) std::cout << " (reason " << *u.lastDisconnectReason << ")";
        std::cout << "\n";
        if (*u.connection == "open") std::cout << "connection open\n";
      }
    };
    sock.onCredsUpdate = [](const wa::auth::AuthCreds&) {
      std::cout << "creds saved\n";
    };

    sock.connect();
    wa::socket::NextAction next = sock.waitForClose();
    creds = sock.creds();  // carry post-pairing creds into a reconnect

    if (next == wa::socket::NextAction::Reconnect) {
      std::cout << "reconnecting...\n";
      continue;
    }
    break;
  }
  return 0;
}
