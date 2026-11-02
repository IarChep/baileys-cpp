#pragma once
// 1:1 WhatsApp calls: the types an application uses. Calls are a layer of the socket
// (socket/calls.h): turn them on with Config::calls.enabled, follow them through the
// events below on sock.ev, act on them with the socket's call methods by call id.
// The engine behind them is voip/call_engine.h (internal).
#include <chrono>
#include <functional>
#include <memory>
#include <span>
#include <string>

#include "voip/codec.h"

namespace wa::voip {

enum class CallPhase { Calling, Ringing, Connecting, Active, Ended };

// 16 kHz mono PCM in 60 ms frames, read and written on the call's media thread.
struct AudioSource {
  virtual ~AudioSource() = default;
  virtual bool read(std::span<float, kAudioFrameSamples> out) = 0;  // false: finished
};
struct AudioSink {
  virtual ~AudioSink() = default;
  virtual void write(std::span<const float, kAudioFrameSamples> pcm) = 0;
};

// Video is H.264 Annex B access units both ways: the application encodes and decodes.
struct VideoFrame {
  std::span<const uint8_t> annexB;
  uint32_t rtpTimestamp = 0;  // 90 kHz
  int rotation = 0;           // clockwise quarter turns to display it upright
  bool keyframe = false;      // holds an IDR
};
struct VideoSink {
  virtual ~VideoSink() = default;
  virtual void write(const VideoFrame& frame) = 0;  // on the media thread
};
// The peer's side of the video, after one of its <video> stanzas.
struct VideoState {
  bool peerSending = false;       // its video is on
  bool upgradeRequested = false;  // it asks to turn this audio call into video: acceptCallVideo / rejectCallVideo
  int orientation = 0;            // its device orientation, 0..3
  int raw = 0;                    // the wire state (stanza.h kVideo*)
};

struct MediaParams;  // voip/call_engine.h
class CallMedia;
using MediaStarter = std::function<std::unique_ptr<CallMedia>(MediaParams)>;

// Config::calls.
struct CallOptions {
  // Off: the socket handles <call> exactly like Baileys (CallUpdate events, rejectCall)
  // and nothing else. On: incoming offers are preaccepted ("our device rings") and the
  // socket's call methods work; everything else waits for the application.
  bool enabled = false;
  AudioCodecPolicy codecPolicy = AudioCodecPolicy::Auto;
  // The callee's <accept> waits for the caller's first <mute_v2> (an earlier one
  // keeps the call ringing); without one it goes out this long after acceptCall.
  std::chrono::milliseconds acceptFallback{3000};
  std::chrono::milliseconds relayTimeout{12000};  // dialling the relay and its first answer
  MediaStarter startMedia;                        // empty: startRelayMedia (voip/media.h)
};

// A snapshot of one live call (socket callInfo).
struct CallInfo {
  std::string callId;
  std::string peer;  // the callee's LID, or the caller's call-creator
  bool incoming = false;
  bool video = false;  // offered as a video call
  CallPhase phase = CallPhase::Calling;
  AudioCodec codec = AudioCodec::Mlow;
  bool muted = false;
  bool sendingVideo = false, receivingVideo = false;
};

// ---- events (sock.ev, on the socket's worker thread). An incoming call is Baileys'
// CallUpdate with status "offer"; these cover what Baileys has no event for.

struct CallStateChanged {
  std::string callId;
  CallPhase phase = CallPhase::Calling;
  // When Ended: hangup, rejected, terminated (or the peer's reason), server:<code>,
  // media_failed, relay_timeout, relay_unusable, relay_closed, send_failed, connection_closed.
  std::string reason;
};
struct CallPeerMuted {
  std::string callId;
  bool muted = false;
};
struct CallVideoState {
  std::string callId;
  VideoState state;
};
// The peer needs a keyframe: the encoder should send an IDR next.
struct CallKeyframeRequest {
  std::string callId;
};

}  // namespace wa::voip
