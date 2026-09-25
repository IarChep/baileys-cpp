// The smallest complete program, using the library directly (no helpers):
// log in with a QR code, print incoming messages, reply "pong" to "ping".
//
//   ./quickstart            (auth folder: auth_info/)
#include <iostream>

#include "baileys.h"
#include "common/example.h"  // only for printQr

int main() {
  wa::auth::Config cfg;
  cfg.tlsCaFile = wa::socket::resolveTlsCaFile("");
  if (auto v = wa::socket::fetchLatestWaWebVersion(cfg.tlsCaFile)) cfg.version = *v;

  // Baileys' useMultiFileAuthState: the folder works with Baileys too.
  wa::auth::MultiFileAuthState auth("auth_info");

  while (true) {  // like makeWASocket: a new socket for every connection
    auto sock = wa::socket::makeWASocket(cfg, auth.state());
    sock->ev.on<wa::socket::CredsUpdate>([&](const wa::socket::CredsUpdate&) { auth.saveCreds(); });
    sock->ev.on<wa::socket::ConnectionUpdate>([](const wa::socket::ConnectionUpdate& u) {
      if (u.qr) example::printQr(*u.qr);
      if (u.connection) std::cout << "connection: " << *u.connection << "\n";
    });
    sock->ev.on<wa::MessagesUpsert>([&](const wa::MessagesUpsert& u) {
      if (u.type != "notify") return;  // skip history / our own copies
      for (const wa::WAMessage& m : u.messages) {
        const proto::Message* c = wa::utils::normalizeMessageContent(m.hasMessage() ? &m.message() : nullptr);
        const std::string text = !c ? "" : c->has_conversation() ? c->conversation() : c->extendedtextmessage().text();
        std::cout << m.key.remoteJid << ": " << text << "\n";
        if (!m.key.fromMe && text == "ping") {
          wa::utils::AnyMessageContent reply;
          reply.text = "pong";
          wa::socket::SendMessageOptions opts;
          opts.quoted = m;  // reply to it
          sock->sendMessage(m.key.remoteJid, reply, opts);
        }
      }
    });
    sock->connect();
    // Reconnect unless the session is gone (logged out, replaced, ...).
    if (sock->waitForClose() != wa::socket::NextAction::Reconnect) return 1;
  }
}
