// Call bot: answers WhatsApp voice calls, plays a WAV file to the caller and
// records the caller to caller-<call id>.wav; or dials a number and does the
// same. WAV files are 16 kHz mono 16-bit (e.g. `ffmpeg -i in.mp3 -ar 16000 -ac 1 hello.wav`).
//
//   ./call_bot answer hello.wav [--opus] [--pair PHONE] [--auth DIR]
//   ./call_bot dial +15551234567 hello.wav [--opus]
//
// --opus: standard Opus instead of MLow (the official clients' default).
#include <iostream>
#include <memory>
#include <mutex>

#include "common/example.h"
#include "voip/audio_io.h"
#include "voip/call.h"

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

// Plays `wav` into the call and records the peer; `onEnd` runs when it is over.
void attach(wa::voip::Call& call, const std::string& wav, std::function<void()> onEnd = {}) {
  call.setSource(wa::voip::wavSource(wav));
  call.setSink(wa::voip::wavRecorder("caller-" + call.id() + ".wav"));
  call.setOnPhase([id = call.id()](wa::voip::CallPhase p) { std::cout << id << ": " << phaseName(p) << "\n"; });
  call.setOnEnd([id = call.id(), onEnd](const std::string& reason) {
    std::cout << id << ": ended (" << reason << "), recorded caller-" << id << ".wav\n";
    if (onEnd) onEnd();
  });
}

}  // namespace

int main(int argc, char** argv) {
  auto opts = example::parseArgs(argc, argv, "usage: call_bot answer FILE.wav | dial NUMBER FILE.wav [--opus]");
  wa::voip::CallClientOptions callOpts;
  std::erase_if(opts.args, [&](const std::string& a) {
    if (a != "--opus") return false;
    callOpts.codecPolicy = wa::voip::AudioCodecPolicy::OpusOnly;
    return true;
  });
  const bool dial = opts.args.size() == 3 && opts.args[0] == "dial";
  if (!dial && !(opts.args.size() == 2 && opts.args[0] == "answer")) {
    std::cerr << "usage: call_bot answer FILE.wav | dial NUMBER FILE.wav [--opus]\n";
    return 2;
  }
  const std::string wav = opts.args.back();
  try {
    (void)wa::voip::wavSource(wav);  // fail early on a wrong format
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    return 2;
  }

  std::mutex mu;
  std::unique_ptr<wa::voip::CallClient> calls;  // one per connection, gone before its socket
  example::Hooks hooks;
  hooks.setup = [&](example::Socket& sock) {
    std::lock_guard<std::mutex> lk(mu);
    calls = std::make_unique<wa::voip::CallClient>(sock, callOpts);
    calls->setOnIncomingCall([&wav, dial](std::shared_ptr<wa::voip::Call> call) {
      std::cout << "incoming call " << call->id() << " from " << call->peer() << "\n";
      if (dial) return call->reject();
      attach(*call, wav);
      call->answer();
    });
  };
  hooks.teardown = [&](example::Socket&) {
    std::lock_guard<std::mutex> lk(mu);
    calls.reset();
  };
  if (dial)
    hooks.onOpen = [&](example::Socket&) {
      std::lock_guard<std::mutex> lk(mu);
      try {
        auto call = calls->call(opts.args[1]);
        std::cout << "calling " << call->peer() << " (" << call->id() << ")\n";
        attach(*call, wav, [] { example::stop(); });
      } catch (const std::exception& e) {
        std::cout << "call failed: " << e.what() << "\n";
        example::stop();
      }
    };
  return example::run(opts, example::makeConfig(), hooks);
}
