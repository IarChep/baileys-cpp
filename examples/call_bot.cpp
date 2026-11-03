// Call bot: answers WhatsApp calls, plays a WAV file to the caller and records the
// caller to caller-<call id>.wav; or dials a number and does the same. With --video
// it also streams H.264 (a .h264 file, looped, or "-" for stdin, e.g. a camera through
// ffmpeg) and records the peer's video to peer-<call id>.h264.
// WAV files are 16 kHz mono 16-bit (`ffmpeg -i in.mp3 -ar 16000 -ac 1 hello.wav`).
//
//   ./call_bot answer hello.wav [--video SRC] [--fps N] [--opus] [--pair PHONE] [--auth DIR]
//   ./call_bot dial +15551234567 hello.wav [--video SRC] [--fps N] [--opus]
//
// A camera on Linux (other OSes: -f avfoundation / -f dshow):
//   ffmpeg -f v4l2 -i /dev/video0 -pix_fmt yuv420p -c:v libx264 -profile:v baseline -tune zerolatency -g 30
//          -bsf:v h264_mp4toannexb -f h264 -   |   ./call_bot answer hello.wav --video - --fps 30
//
// --opus: standard Opus instead of MLow (the official clients' default).
#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

#include "common/example.h"
#include "voip/audio_io.h"
#include "voip/h264.h"

namespace {

// Runs a call action; a call that ended meanwhile (404) or one in the wrong phase (409)
// is only worth a line.
template <class F>
bool attempt(const std::string& id, F&& f) {
  try {
    f();
    return true;
  } catch (const wa::WaError& e) {
    std::cout << id << ": " << e.what() << "\n";
    return false;
  }
}

const char* phaseName(wa::CallPhase p) {
  switch (p) {
    case wa::CallPhase::Calling: return "calling";
    case wa::CallPhase::Ringing: return "ringing";
    case wa::CallPhase::Connecting: return "connecting";
    case wa::CallPhase::Active: return "active";
    case wa::CallPhase::Ended: return "ended";
  }
  return "?";
}

struct VideoSource {
  std::string path;  // empty: no video; "-": stdin
  int fps = 15;
};

// One call's video feeder: told to stop when the call ends, asked for keyframes.
struct Feed {
  std::atomic<bool> stop{false}, keyframe{false};
};

// Feeds a call with access units until it ends: a file looped at `fps`, jumping to its next
// keyframe when the peer lost the picture; stdin as fast as the encoder writes, relying on
// its keyframe interval (-g) after a loss.
void feedVideo(example::Socket& sock, const std::string& id, const VideoSource& src, Feed& feed) {
  const auto frame = std::chrono::microseconds(1'000'000 / src.fps);
  wa::voip::AccessUnitSplitter splitter;
  std::vector<wa::Bytes> file;
  if (src.path != "-") {
    std::ifstream in(src.path, std::ios::binary);
    const wa::Bytes all((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    file = splitter.push(all);
    for (auto& au : splitter.flush()) file.push_back(std::move(au));
    if (file.empty()) {
      std::cout << src.path << ": no H.264 access units\n";
      return;
    }
  }
  auto next = std::chrono::steady_clock::now();
  size_t at = 0;
  std::vector<wa::Bytes> pending;
  while (!feed.stop) {
    wa::Bytes au;
    if (!file.empty()) {
      if (feed.keyframe.exchange(false))  // the peer lost the picture: on to the next IDR
        for (size_t k = 1; k <= file.size(); ++k)
          if (wa::voip::auHasIdr(file[(at + k) % file.size()])) {
            at = (at + k) % file.size();
            break;
          }
      au = file[at];
      at = (at + 1) % file.size();
    } else {
      while (pending.empty()) {
        uint8_t buf[16384];
        const size_t n = std::fread(buf, 1, sizeof buf, stdin);
        if (n == 0) return;  // the encoder is gone
        pending = splitter.push(std::span(buf, n));
      }
      au = std::move(pending.front());  // the camera paces itself; the library sheds overload
      pending.erase(pending.begin());
    }
    try {
      sock.sendCallVideo(id, au, frame);
    } catch (const wa::WaError&) {
      return;  // the call is over
    }
    if (!file.empty()) std::this_thread::sleep_until(next += frame);
  }
}

class Bot {
 public:
  Bot(std::string wav, VideoSource video, bool dialing)
      : wav_(std::move(wav)), video_(std::move(video)), dialing_(dialing) {}

  // Every new socket: the call events.
  void setup(example::Socket& sock) {
    {
      std::lock_guard<std::mutex> lk(mu_);
      feeds_.clear();  // the last connection's calls ended with it
    }
    sock.ev.on<wa::CallUpdate>([this, &sock](const wa::CallUpdate& u) {
      for (const auto& c : u.calls) {
        if (c.status != "offer" || c.isGroup.value_or(false)) continue;
        const bool video = c.isVideo.value_or(false);
        std::cout << "incoming " << (video ? "video" : "voice") << " call " << c.id << " from " << c.from << "\n";
        if (dialing_) {
          attempt(c.id, [&] { sock.rejectCall(c.id, c.from); });
          continue;
        }
        attach(sock, c.id);
        if (!attempt(c.id, [&] { sock.acceptCall(c.id); })) continue;
        if (!video && !video_.path.empty())  // ask to turn it into video
          attempt(c.id, [&] { sock.startCallVideo(c.id); });
      }
    });
    sock.ev.on<wa::CallStateChanged>([this](const wa::CallStateChanged& s) {
      if (s.phase != wa::CallPhase::Ended) {
        std::cout << s.callId << ": " << phaseName(s.phase) << "\n";
        return;
      }
      std::cout << s.callId << ": ended (" << s.reason << "), recorded caller-" << s.callId << ".wav / peer-"
                << s.callId << ".h264\n";
      std::lock_guard<std::mutex> lk(mu_);
      if (auto f = feeds_.find(s.callId); f != feeds_.end()) f->second->stop = true;
      if (s.callId == dialed_) example::stop();
    });
    // The peer turns its camera on: show ours too, if we have one.
    sock.ev.on<wa::CallVideoState>([this, &sock](const wa::CallVideoState& v) {
      std::cout << v.callId << ": peer video " << (v.state.peerSending ? "on" : "off")
                << (v.state.upgradeRequested ? ", asks for video" : "") << "\n";
      if (!v.state.upgradeRequested) return;
      if (attempt(v.callId, [&] { sock.acceptCallVideo(v.callId); }) && !video_.path.empty())
        attempt(v.callId, [&] { sock.startCallVideo(v.callId); });
    });
    sock.ev.on<wa::CallKeyframeRequest>([this](const wa::CallKeyframeRequest& k) {
      std::lock_guard<std::mutex> lk(mu_);
      if (auto f = feeds_.find(k.callId); f != feeds_.end()) f->second->keyframe = true;
    });
  }

  // Plays the WAV, records the peer, streams and records video.
  void attach(example::Socket& sock, const std::string& id) {
    const bool live = attempt(id, [&] {
      sock.setCallAudio(id, wa::wavSource(wav_), wa::wavRecorder("caller-" + id + ".wav"));
      sock.setCallVideoSink(id, wa::annexBRecorder("peer-" + id + ".h264"));
    });
    if (!live) return;
    if (video_.path.empty()) return;
    auto feed = std::make_shared<Feed>();
    {
      std::lock_guard<std::mutex> lk(mu_);
      feeds_[id] = feed;
    }
    // joined before this connection's socket goes away; the call's end stops it
    example::background([&sock, id, src = video_, feed] { feedVideo(sock, id, src, *feed); });
  }

  // Dials once the connection is open; the bot stops when that call ends.
  void dial(example::Socket& sock, const std::string& target) {
    std::string id;
    try {
      id = sock.offerCall(target, {.video = !video_.path.empty()});
    } catch (const wa::WaError& e) {
      std::cout << "call failed: " << e.what() << "\n";
      example::stop();
      return;
    }
    std::cout << "calling " << target << " (" << id << ")\n";
    {
      std::lock_guard<std::mutex> lk(mu_);
      dialed_ = id;
    }
    attach(sock, id);
  }

 private:
  std::string wav_;
  VideoSource video_;
  bool dialing_;
  std::mutex mu_;
  std::map<std::string, std::shared_ptr<Feed>> feeds_;
  std::string dialed_;
};

}  // namespace

int main(int argc, char** argv) {
  const char* usage = "usage: call_bot answer FILE.wav | dial NUMBER FILE.wav [--video FILE.h264|-] [--fps N] [--opus]";
  auto opts = example::parseArgs(argc, argv, usage);
  wa::Config cfg = example::makeConfig();
  cfg.calls.enabled = true;
  VideoSource video;
  std::vector<std::string> args;
  for (size_t i = 0; i < opts.args.size(); ++i) {
    const std::string& a = opts.args[i];
    if (a == "--opus") cfg.calls.codecPolicy = wa::AudioCodecPolicy::OpusOnly;
    else if (a == "--video" && i + 1 < opts.args.size()) video.path = opts.args[++i];
    else if (a == "--fps" && i + 1 < opts.args.size()) {
      const std::string& v = opts.args[++i];
      int fps = 15;
      std::from_chars(v.data(), v.data() + v.size(), fps);
      video.fps = std::clamp(fps, 1, 60);
    } else args.push_back(a);
  }
  const bool dial = args.size() == 3 && args[0] == "dial";
  if (!dial && !(args.size() == 2 && args[0] == "answer")) {
    std::cerr << usage << "\n";
    return 2;
  }
  const std::string wav = args.back();
  try {
    (void)wa::wavSource(wav);  // fail early on a wrong format
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    return 2;
  }

  Bot bot(wav, video, dial);
  example::Hooks hooks;
  hooks.setup = [&](example::Socket& sock) { bot.setup(sock); };
  if (dial) hooks.onOpen = [&](example::Socket& sock) { bot.dial(sock, args[1]); };
  return example::run(opts, std::move(cfg), hooks);
}
