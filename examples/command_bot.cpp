// A command bot showing most message types. Send it:
//   !help  !ping  !react  !poll Q | A | B  !location  !contact  !typing
//   !edit  !delete  !mention  !time  !group
// Poll votes are decrypted and tallied (config.getMessage returns the polls
// we sent, which is what vote decryption needs).
//
//   ./command_bot [--pair PHONE] [--auth DIR]
#include <ctime>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <thread>

#include "common/example.h"

namespace {

std::mutex gPollsMtx;
std::map<std::string, proto::WebMessageInfo> gPolls;  // poll id -> the poll (+ its votes)

std::vector<std::string> split(const std::string& s, char sep) {
  std::vector<std::string> out;
  std::stringstream ss(s);
  for (std::string part; std::getline(ss, part, sep);) {
    part.erase(0, part.find_first_not_of(' '));
    part.erase(part.find_last_not_of(' ') + 1);
    if (!part.empty()) out.push_back(part);
  }
  return out;
}

void handle(example::Socket& sock, const wa::WAMessage& m, const std::string& body) {
  const std::string chat = m.key.remoteJid;
  wa::socket::SendMessageOptions quote;
  quote.quoted = m;
  auto say = [&](const std::string& t) {
    wa::utils::AnyMessageContent c;
    c.text = t;
    return sock.sendMessage(chat, c, quote);
  };
  const std::string cmd = body.substr(0, body.find(' '));
  const std::string rest = body.size() > cmd.size() ? body.substr(cmd.size() + 1) : "";

  if (cmd == "!help") {
    say("commands: !ping !react !poll Q | A | B !location !contact !typing !edit !delete !mention !time !group");
  } else if (cmd == "!ping") {
    say("pong");
  } else if (cmd == "!react") {
    wa::utils::AnyMessageContent c;
    proto::Message_ReactionMessage r;
    *r.mutable_key() = m.key.toProto();
    r.set_text("\xF0\x9F\x91\x8D");  // thumbs up
    c.react = r;
    sock.sendMessage(chat, c);
  } else if (cmd == "!poll") {
    auto parts = split(rest, '|');
    if (parts.size() < 3) return (void)say("usage: !poll Question | option | option ...");
    wa::utils::AnyMessageContent c;
    c.poll = wa::utils::PollContent{parts[0], {parts.begin() + 1, parts.end()}, 1};
    const wa::WAMessage sent = sock.sendMessage(chat, c);
    std::lock_guard<std::mutex> lk(gPollsMtx);
    gPolls[sent.key.id] = sent.toProto();
  } else if (cmd == "!location") {
    wa::utils::AnyMessageContent c;
    proto::Message_LocationMessage loc;
    loc.set_degreeslatitude(55.7539);
    loc.set_degreeslongitude(37.6208);
    loc.set_name("Red Square");
    c.location = loc;
    sock.sendMessage(chat, c, quote);
  } else if (cmd == "!contact") {
    wa::utils::AnyMessageContent c;
    c.contacts = std::vector<wa::utils::ContactCard>{{"WhatsApp Support",
                                                      "BEGIN:VCARD\nVERSION:3.0\nFN:WhatsApp Support\n"
                                                      "TEL;type=CELL;waid=16505361212:+1 650 536 1212\nEND:VCARD"}};
    sock.sendMessage(chat, c);
  } else if (cmd == "!typing") {
    sock.presenceSubscribe(chat);
    sock.sendPresenceUpdate("composing", chat);
    std::this_thread::sleep_for(std::chrono::seconds(2));
    sock.sendPresenceUpdate("paused", chat);
    say("done typing");
  } else if (cmd == "!edit") {
    const wa::WAMessage sent = say("this text will change...");
    std::this_thread::sleep_for(std::chrono::seconds(2));
    wa::utils::AnyMessageContent c;
    c.text = "...edited!";
    c.edit = sent.key;
    sock.sendMessage(chat, c);
  } else if (cmd == "!delete") {
    const wa::WAMessage sent = say("this message deletes itself in 3 s");
    std::this_thread::sleep_for(std::chrono::seconds(3));
    wa::utils::AnyMessageContent c;
    c.deleteKey = sent.key;
    sock.sendMessage(chat, c);
  } else if (cmd == "!mention") {
    const std::string who = example::senderOf(m);
    wa::utils::AnyMessageContent c;
    c.text = "hello @" + who.substr(0, who.find('@'));
    c.mentions = {who};
    sock.sendMessage(chat, c);
  } else if (cmd == "!time") {
    const std::time_t now = std::time(nullptr);
    char buf[64];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S UTC", std::gmtime(&now));
    say(buf);
  } else if (cmd == "!group") {
    if (!wa::binary::isJidGroup(chat)) return (void)say("not a group");
    const wa::GroupMetadata g = sock.groupMetadata(chat);
    std::string admins;
    for (const auto& p : g.participants)
      if (p.admin) admins += "\n  " + p.id + " (" + *p.admin + ")";
    say("\"" + g.subject.value_or("") + "\": " + std::to_string(g.participants.size()) + " members, admins:" + admins);
  }
}

}  // namespace

int main(int argc, char** argv) {
  const auto opts = example::parseArgs(argc, argv, "usage: command_bot");
  auto cfg = example::makeConfig();
  // Poll votes are encrypted with the poll's secret: hand the poll back.
  cfg.getMessage = [](const wa::WAMessageKey& key) -> std::optional<proto::Message> {
    std::lock_guard<std::mutex> lk(gPollsMtx);
    auto it = gPolls.find(key.id);
    if (it == gPolls.end()) return std::nullopt;
    return it->second.message();
  };

  example::Hooks hooks;
  hooks.setup = [](example::Socket& sock) {
    sock.ev.on<wa::MessagesUpsert>([&sock](const wa::MessagesUpsert& u) {
      if (u.type != "notify") return;
      for (const wa::WAMessage& m : u.messages) {
        const std::string body = example::describe(m);
        if (m.key.fromMe || body.empty() || body[0] != '!') continue;
        std::cout << example::senderOf(m) << ": " << body << "\n";
        // sleeps and round trips: off the event thread
        example::background([&sock, m, body] { handle(sock, m, body); });
      }
    });
    // votes arrive as updates of the poll message
    sock.ev.on<wa::MessagesUpdate>([](const wa::MessagesUpdate& u) {
      for (const auto& up : u.updates) {
        if (up.update.pollupdates_size() == 0) continue;
        std::lock_guard<std::mutex> lk(gPollsMtx);
        auto it = gPolls.find(up.key.id);
        if (it == gPolls.end()) continue;
        for (const auto& v : up.update.pollupdates()) wa::utils::updateMessageWithPollUpdate(it->second, v);
        std::cout << "poll \"" << it->second.message().pollcreationmessagev3().name() << "\":\n";
        for (const auto& opt : wa::utils::getAggregateVotesInPollMessage(it->second))
          std::cout << "  " << opt.name << ": " << opt.voters.size() << "\n";
      }
    });
  };
  return example::run(opts, cfg, hooks);
}
