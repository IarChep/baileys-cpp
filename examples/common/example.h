#pragma once
// Shared scaffolding for the examples: command-line flags, the WA Web
// version, QR / pairing-code login, the reconnect loop and Ctrl+C.
#include <functional>
#include <string>
#include <vector>

#include "baileys.h"

namespace example {

using Socket = wa::socket::WASocketFull;

struct Options {
  std::string authFolder = "auth_info";  // --auth DIR (Baileys' useMultiFileAuthState folder)
  std::string pairPhone;                 // --pair PHONE: log in with a pairing code
  std::string proxy;                     // --proxy URL (Config::agent + fetchAgent)
  std::vector<std::string> args;         // everything else, in order
};

// Parses --auth, --pair, --proxy, --verbose/--debug (log level) and --help (prints
// `usage` + the common flags and exits); the rest ends up in Options::args.
Options parseArgs(int argc, char** argv, const std::string& usage);

// A Config with a CA bundle, the current WA Web version (WhatsApp rejects
// old ones with 405) and the --proxy of parseArgs() as agent + fetchAgent.
wa::auth::Config makeConfig();

void printQr(const std::string& data);
// "+7 900 123-45-67" -> "79001234567@s.whatsapp.net"; JIDs pass through.
std::string toJid(const std::string& phoneOrJid);
// Text, caption, or "<imageMessage>" etc. for printing.
std::string describe(const wa::WAMessage& m);
// Who sent it: participant in groups, else the chat; "me" for our own.
std::string senderOf(const wa::WAMessage& m);

struct Hooks {
  // Every new socket, before it connects: add your listeners here.
  std::function<void(Socket&)> setup;
  // Each time the connection opens, on a thread of its own: may block
  // (send messages, run queries). Call stop() when the example is done.
  std::function<void(Socket&)> onOpen;
  // The connection ended, before its socket goes away: drop what setup attached.
  std::function<void(Socket&)> teardown;
};

// Keeps a session up: shows the QR (or requests a pairing code), saves the
// creds, reconnects with backoff. Returns an exit code for main() once stop()
// was called, Ctrl+C was pressed, or the session was logged out.
int run(const Options& opts, wa::auth::Config cfg, Hooks hooks);

// Ends run() (any thread, also from listeners and onOpen).
void stop();

// Runs `task` on a thread of its own, tied to the current connection: it is
// joined before that socket goes away. For slow work (downloads, sleeps,
// several round trips) started from a listener, which runs on the socket's
// event thread.
void background(std::function<void()> task);

}  // namespace example
