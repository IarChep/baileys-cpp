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
#include "voip/call.h"
#include "voip/h264.h"

namespace {

const char* phaseName(wa::voip::CallPhase p) {
  switch (p) {
    case wa::voip::CallPhase::Calling: return "calling";
    case wa::voip::CallPhase::Ringing: return "ringing";
    case wa::voip::CallPhase::Connecting: return "connecting";
    case wa::voip::CallPhase::Active: return "active";
    case wa::voip::CallPhase::Ended: return "ended";
  }
  return "?";
}

struct VideoSource {
  std::string path;  // empty: no video; "-": stdin
  int fps = 15;
};

// Feeds a call with access units until it ends: a file looped at `fps`, jumping to its next
// keyframe when the peer lost the picture; stdin as fast as the encoder writes, relying on
// its keyframe interval (-g) after a loss.
void feedVideo(std::stop_token stop, std::shared_ptr<wa::voip::Call> call, VideoSource src) {
  const auto frame = std::chrono::microseconds(1'000'000 / src.fps);
  auto keyframe = std::make_shared<std::atomic<bool>>(false);  // the call outlives this thread
  call->setOnKeyframeRequest([keyframe] { *keyframe = true; });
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
  while (!stop.stop_requested() && call->phase() != wa::voip::CallPhase::Ended) {
    wa::Bytes au;
    if (!file.empty()) {
      if (keyframe->exchange(false))  // the peer lost the picture: on to the next IDR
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
    call->sendVideo(au, frame);
    if (!file.empty()) std::this_thread::sleep_until(next += frame);
  }
}

class Bot {
 public:
  Bot(std::string wav, VideoSource video) : wav_(std::move(wav)), video_(std::move(video)) {}

  // Plays the WAV, records the peer, streams and records video; `onEnd` when it is over.
  void attach(const std::shared_ptr<wa::voip::Call>& call, std::function<void()> onEnd = {}) {
    const std::string id = call->id();
    call->setSource(wa::voip::wavSource(wav_));
    call->setSink(wa::voip::wavRecorder("caller-" + id + ".wav"));
    call->setVideoSink(wa::voip::annexBRecorder("peer-" + id + ".h264"));
    call->setOnPhase([id](wa::voip::CallPhase p) { std::cout << id << ": " << phaseName(p) << "\n"; });
    call->setOnEnd([this, id, onEnd](const std::string& reason) {
      std::cout << id << ": ended (" << reason << "), recorded caller-" << id << ".wav / peer-" << id << ".h264\n";
      std::lock_guard<std::mutex> lk(mu_);
      if (auto f = feeders_.find(id); f != feeders_.end()) f->second.request_stop();
      if (onEnd) onEnd();
    });
    // The peer turns its camera on: show ours too, if we have one.
    std::weak_ptr<wa::voip::Call> weak = call;
    const bool haveVideo = !video_.path.empty();
    call->setOnVideoState([weak, id, haveVideo](const wa::voip::VideoState& v) {
      std::cout << id << ": peer video " << (v.peerSending ? "on" : "off")
                << (v.upgradeRequested ? ", asks for video" : "") << "\n";
      if (auto c = weak.lock(); c && v.upgradeRequested) {
        c->acceptVideo();
        if (haveVideo) c->startVideo();
      }
    });
    if (haveVideo) {
      std::lock_guard<std::mutex> lk(mu_);
      feeders_.emplace(id, std::jthread(feedVideo, call, video_));
    }
  }

  // The connection ended: stop every feeder before its call's client goes.
  void stopFeeders() {
    std::map<std::string, std::jthread> feeders;
    {
      std::lock_guard<std::mutex> lk(mu_);
      feeders.swap(feeders_);
    }  // joined here
  }

  const VideoSource& video() const { return video_; }

 private:
  std::string wav_;
  VideoSource video_;
  std::mutex mu_;
  std::map<std::string, std::jthread> feeders_;
};

}  // namespace

int main(int argc, char** argv) {
  const char* usage = "usage: call_bot answer FILE.wav | dial NUMBER FILE.wav [--video FILE.h264|-] [--fps N] [--opus]";
  auto opts = example::parseArgs(argc, argv, usage);
  wa::voip::CallClientOptions callOpts;
  VideoSource video;
  std::vector<std::string> args;
  for (size_t i = 0; i < opts.args.size(); ++i) {
    const std::string& a = opts.args[i];
    if (a == "--opus") callOpts.codecPolicy = wa::voip::AudioCodecPolicy::OpusOnly;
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
    (void)wa::voip::wavSource(wav);  // fail early on a wrong format
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    return 2;
  }

  Bot bot(wav, video);
  std::mutex mu;
  std::unique_ptr<wa::voip::CallClient> calls;  // one per connection, gone before its socket
  example::Hooks hooks;
  hooks.setup = [&](example::Socket& sock) {
    std::lock_guard<std::mutex> lk(mu);
    calls = std::make_unique<wa::voip::CallClient>(sock, callOpts);
    calls->setOnIncomingCall([&bot, dial](std::shared_ptr<wa::voip::Call> call) {
      std::cout << "incoming " << (call->video() ? "video" : "voice") << " call " << call->id() << " from "
                << call->peer() << "\n";
      if (dial) return call->reject();
      bot.attach(call);
      call->answer();
      if (!call->video() && !bot.video().path.empty()) call->startVideo();  // ask to turn it into video
    });
  };
  hooks.teardown = [&](example::Socket&) {
    bot.stopFeeders();
    std::lock_guard<std::mutex> lk(mu);
    calls.reset();
  };
  if (dial)
    hooks.onOpen = [&](example::Socket&) {
      std::lock_guard<std::mutex> lk(mu);
      try {
        auto call = calls->call(args[1], !video.path.empty());
        std::cout << "calling " << call->peer() << " (" << call->id() << ")\n";
        bot.attach(call, [] { example::stop(); });
      } catch (const std::exception& e) {
        std::cout << "call failed: " << e.what() << "\n";
        example::stop();
      }
    };
  return example::run(opts, example::makeConfig(), hooks);
}
