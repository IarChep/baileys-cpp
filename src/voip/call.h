#pragma once
// 1:1 WhatsApp calls on top of a connected socket: CallClient places and receives
// calls (offer / preaccept / accept / relay / terminate signaling), Call is the
// handle of one call. Media (relay, SRTP, codec) runs behind the startMedia seam.
//
// THREADING: signaling runs on the socket worker; Call's methods may be called
// from any thread. Callbacks run on the worker for events from the server and on
// the calling thread for answer()/hangup()/reject(); they never run once
// ~CallClient has started (it ends live calls silently), and one at a time: do
// not call in while holding a lock your callbacks take. Destroy the CallClient
// before its socket.
//
// Port of meowcaller engine.go @ c48c3e2 (Rajeh Taher, MIT), minus group calls and
// video transitions; the answer's capability, the Opus <voip_settings> and codec
// negotiation follow whatsapp-rust src/voip/facade.rs @ 0d1373a8 (João Lucas de
// Oliveira Lopes, MIT).
#include <chrono>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "socket/make_socket.h"
#include "voip/codec.h"
#include "voip/stanza.h"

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
  bool upgradeRequested = false;  // it asks to turn this audio call into video: acceptVideo() / rejectVideo()
  int orientation = 0;            // its device orientation, 0..3
  int raw = 0;                    // the wire state (stanza.h kVideo*)
};

class Call;

// What a call's media needs; handed to startMedia once the call key and the
// relay allocation are both known (and, for an incoming call, it was answered).
struct MediaParams {
  std::string callId;
  std::string selfLid, peerLid;  // device-qualified: SRTP send / receive keys
  Bytes callKey;                 // 32 bytes; the media wipes its copy when it ends
  RelayData relay;
  bool inbound = false;
  std::weak_ptr<Call> call;  // codec(), muted(), source(), sink()
  // Dialling the relay and its first answer; the media gives up after that.
  std::chrono::milliseconds relayTimeout{12000};
  // Called on the media thread: the first authenticated audio, and the media
  // giving up on its own ("relay_unusable", "relay_timeout", "relay_closed").
  std::function<void()> onActive;
  std::function<void(const std::string& reason)> onEnded;
};

// A call's running media. Destruction stops and joins it.
class CallMedia {
 public:
  virtual ~CallMedia() = default;
  // Another peer device answered / was elected: re-derive the receive keys.
  virtual void rekeyPeer(const std::string& peerLid) = 0;
};
using MediaStarter = std::function<std::unique_ptr<CallMedia>(MediaParams)>;

struct CallClientOptions {
  AudioCodecPolicy codecPolicy = AudioCodecPolicy::Auto;
  // The callee's <accept> waits for the caller's first <mute_v2> (an earlier one
  // keeps the call ringing); without one it goes out this long after answer().
  std::chrono::milliseconds acceptFallback{3000};
  std::chrono::milliseconds relayTimeout{12000};  // MediaParams::relayTimeout
  MediaStarter startMedia;                        // empty: startRelayMedia (voip/media.h)
};

// The socket as the call engine sees it. CallClient(WASocketFull&) adapts the real
// one; tests and fuzz_call_engine plug in a fake.
class CallPort {
 public:
  virtual ~CallPort() = default;
  // Routes every <call> stanza (true: acked by the engine) and every
  // <ack class="call"> to the engine; empty functions unhook it.
  virtual void hook(std::function<bool(const BinaryNode&)> onCall, std::function<void(const BinaryNode&)> onAck) = 0;
  virtual void send(const BinaryNode& node) = 0;
  // Runs `task` on the thread that delivers the stanzas.
  virtual void schedule(std::chrono::milliseconds delay, std::function<void()> task) = 0;
  virtual std::string selfLid() = 0;  // device-qualified; throws when the session has none
  virtual std::string newStanzaId() = 0;
  virtual std::optional<std::string> lidForPn(const std::string& pnJid) = 0;
  virtual std::vector<std::string> devices(const std::string& lid) = 0;
  // Signal-encrypts `plaintext` (a padded Message) for each device, starting sessions as needed.
  virtual std::vector<OfferDeviceKey> encrypt(const std::vector<std::string>& devices, const Bytes& plaintext) = 0;
  virtual Bytes decrypt(const std::string& from, const std::string& type, const Bytes& ciphertext) = 0;
  virtual std::optional<Bytes> privacyToken(const std::string& peerLid) = 0;
  virtual Bytes deviceIdentity() = 0;  // the <device-identity> of a pkmsg offer
};

class CallEngine;

class Call {
 public:
  [[nodiscard]] const std::string& id() const { return id_; }  // [0-9A-Za-z]{1,64}
  // Who we talk to: the callee's LID, or the caller's call-creator.
  [[nodiscard]] const std::string& peer() const { return peer_; }
  [[nodiscard]] bool incoming() const { return incoming_; }
  [[nodiscard]] bool video() const { return video_; }
  [[nodiscard]] CallPhase phase() const;
  [[nodiscard]] AudioCodec codec() const;  // follows the peer's capability

  void answer();  // incoming, while ringing
  void reject();  // incoming, before answer
  void hangup();
  void setMuted(bool muted);
  [[nodiscard]] bool muted() const;

  void setSource(std::shared_ptr<AudioSource> source);
  void setSink(std::shared_ptr<AudioSink> sink);
  [[nodiscard]] std::shared_ptr<AudioSource> source() const;
  [[nodiscard]] std::shared_ptr<AudioSink> sink() const;

  void setOnPhase(std::function<void(CallPhase)> fn);
  // Runs at once when the call has already ended (the server can refuse an
  // offer before call() returns).
  void setOnEnd(std::function<void(const std::string& reason)> fn);
  void setOnPeerMute(std::function<void(bool muted)> fn);

  // ---- video (H.264 Annex B both ways; see VideoFrame) ----
  // One encoded access unit and how long it shows; any thread, never blocks. Dropped while
  // we are not sending; after startVideo(), a peer's acceptance, a lost packet at the peer or
  // a full queue, only an IDR goes out next (onKeyframeRequest asks the encoder for one).
  void sendVideo(std::span<const uint8_t> annexB, std::chrono::microseconds duration);
  void setVideoSink(std::shared_ptr<VideoSink> sink);
  [[nodiscard]] std::shared_ptr<VideoSink> videoSink() const;
  void startVideo();   // a video call: (re)enable sending; an audio call: ask the peer to upgrade
  void stopVideo();
  void acceptVideo();  // the peer's upgrade request: receive its video (sending is startVideo())
  void rejectVideo();
  void setVideoOrientation(int quarterTurns);  // 0..3, our device's
  [[nodiscard]] bool sendingVideo() const;
  [[nodiscard]] bool receivingVideo() const;
  // Without a listener an upgrade request is accepted automatically.
  void setOnVideoState(std::function<void(const VideoState&)> fn);
  void setOnKeyframeRequest(std::function<void()> fn);

  // ---- the media thread's side ----
  struct QueuedVideo {
    Bytes annexB;
    uint32_t strideTicks = 0;
    bool idr = false;
  };
  [[nodiscard]] std::optional<QueuedVideo> takeVideo();  // the next access unit to send, if any
  [[nodiscard]] int videoOrientation() const;
  void requestKeyframe();  // the peer lost video: send an IDR next
  void peerVideoSeen();    // a video access unit arrived

  Call(std::weak_ptr<CallEngine> engine, std::string id, std::string peer, bool incoming, bool video);

 private:
  friend class CallEngine;

  const std::weak_ptr<CallEngine> engine_;
  const std::string id_, peer_;
  const bool incoming_, video_;

  mutable std::mutex mu_;
  CallPhase phase_ = CallPhase::Calling;
  AudioCodec codec_ = AudioCodec::Mlow;
  std::string to_, creator_;  // <call to>, call-creator of our stanzas
  std::string selfLid_, peerLid_;
  Bytes callKey_;
  std::optional<RelayData> relay_;
  bool answered_ = false, acceptPending_ = false, sawMuteV2_ = false, mediaStarted_ = false, muted_ = false;
  std::shared_ptr<CallMedia> media_;
  std::shared_ptr<AudioSource> source_;
  std::shared_ptr<AudioSink> sink_;
  std::function<void(CallPhase)> onPhase_;
  std::function<void(const std::string&)> onEnd_;
  std::function<void(bool)> onPeerMute_;
  std::string endReason_;
  // video
  // Only an IDR goes out next; `ask` gets the keyframe listener when the encoder should hear
  // of it (always when `fresh`, else once until an IDR went out).
  void gateOnKeyframeLocked(std::function<void()>& ask, bool fresh);
  bool localVideo_ = false, videoGate_ = false, remoteVideo_ = false, peerUpgrade_ = false;
  bool videoSession_ = false;  // video was negotiated: startVideo() re-enables instead of asking
  bool keyframeGate_ = true, keyframeAsked_ = false;
  int orientation_ = 0;
  std::deque<QueuedVideo> videoQueue_;
  std::shared_ptr<VideoSink> videoSink_;
  std::function<void(const VideoState&)> onVideoState_;
  std::function<void()> onKeyframeRequest_;
};

class CallClient {
 public:
  // Registers the socket hooks: construct before sock.connect().
  explicit CallClient(socket::WASocketFull& sock, CallClientOptions options = {});
  CallClient(std::shared_ptr<CallPort> port, CallClientOptions options = {});
  ~CallClient();  // ends live calls (terminate, no callbacks), stops their media
  CallClient(const CallClient&) = delete;
  CallClient& operator=(const CallClient&) = delete;

  // target: a phone number, a PN JID or a LID. Blocks on USync / pre-keys; throws
  // WaError when the peer cannot be reached.
  std::shared_ptr<Call> call(const std::string& target, bool video = false);
  // Runs on the worker for each new incoming call, already preaccepted.
  void setOnIncomingCall(std::function<void(std::shared_ptr<Call>)> fn);

 private:
  std::shared_ptr<CallEngine> engine_;
};

}  // namespace wa::voip
