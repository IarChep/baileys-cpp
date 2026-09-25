// Sends one message and exits once the server has it.
//
//   ./send_message JID_OR_PHONE text "hello"
//   ./send_message JID image photo.jpg ["caption"]
//   ./send_message JID video clip.mp4 ["caption"]
//   ./send_message JID voice note.ogg        (voice note: duration + waveform computed)
//   ./send_message JID audio song.mp3
//   ./send_message JID document report.pdf
//   ./send_message JID sticker sticker.webp
//   ./send_message JID location 55.75 37.62 ["name"]
//   ./send_message JID poll "Question" "A" "B" ...
//   ./send_message JID link "look: https://example.com"   (with a link preview)
#include <filesystem>
#include <iostream>

#include "common/example.h"

int main(int argc, char** argv) {
  auto opts = example::parseArgs(argc, argv,
                                 "usage: send_message JID_OR_PHONE KIND ARGS...\n"
                                 "  KIND: text | image | video | voice | audio | document | sticker | location | poll | link");
  if (opts.args.size() < 3) {
    std::cerr << "usage: send_message JID_OR_PHONE KIND ARGS... (--help)\n";
    return 2;
  }
  const std::string jid = example::toJid(opts.args[0]);
  const std::string kind = opts.args[1];
  const std::vector<std::string> a(opts.args.begin() + 2, opts.args.end());
  auto arg = [&](size_t i, const std::string& def = "") { return i < a.size() ? a[i] : def; };

  wa::utils::AnyMessageContent content;
  auto media = [&](bool caption) {
    wa::utils::MediaMessageInput in;
    in.media = wa::utils::MediaInput::fromFile(arg(0));
    if (caption) in.caption = arg(1);
    return in;
  };
  if (kind == "text") content.text = arg(0);
  else if (kind == "image") content.image = media(true);
  else if (kind == "video") content.video = media(true);
  else if (kind == "document") {
    auto in = media(false);
    in.fileName = std::filesystem::path(arg(0)).filename().string();
    content.document = in;
  } else if (kind == "voice" || kind == "audio") {
    auto in = media(false);
    in.ptt = kind == "voice";
    if (in.ptt) in.mimetype = "audio/ogg; codecs=opus";
    else if (arg(0).ends_with(".mp3")) in.mimetype = "audio/mpeg";
    content.audio = in;
  } else if (kind == "sticker") content.sticker = media(false);
  else if (kind == "location") {
    proto::Message_LocationMessage loc;
    loc.set_degreeslatitude(std::stod(arg(0, "0")));
    loc.set_degreeslongitude(std::stod(arg(1, "0")));
    if (!arg(2).empty()) loc.set_name(arg(2));
    content.location = loc;
  } else if (kind == "poll") {
    content.poll = wa::utils::PollContent{arg(0), {a.begin() + std::min<size_t>(1, a.size()), a.end()}, 1};
  } else if (kind == "link") {
    content.text = arg(0);  // the preview is fetched because of cfg.linkPreviews
  } else {
    std::cerr << "unknown kind " << kind << "\n";
    return 2;
  }

  auto cfg = example::makeConfig();
  cfg.linkPreviews = kind == "link";
  cfg.markOnlineOnConnect = false;  // do not show us online just for this

  int result = 1;
  example::Hooks hooks;
  hooks.onOpen = [&](example::Socket& sock) {
    // Pick the id up front so we can wait for the server's <ack> of it
    // (registered before sending: no race with a fast ack).
    wa::socket::SendMessageOptions send;
    send.messageId = wa::utils::generateMessageIDV2(sock.user()->id);
    const wa::binary::BinaryNode ack = sock.waitForStanza(
        [&](const wa::binary::BinaryNode& n) {
          return n.tag == "ack" && wa::binary::attrOr(n, "id") == send.messageId;
        },
        std::chrono::seconds(60), [&] { sock.sendMessage(jid, content, send); });
    const std::string error = wa::binary::attrOr(ack, "error");
    std::cout << (error.empty() ? "sent " : "rejected (" + error + ") ") << send.messageId << " to " << jid << "\n";
    result = error.empty() ? 0 : 1;
    example::stop();
  };
  const int rc = example::run(opts, cfg, hooks);
  return rc ? rc : result;
}
