#pragma once
// The call engine (internal): the signaling of 1:1 calls (offer / preaccept / accept /
// relay / terminate) behind socket/calls.h, Call (one call's state, shared with its
// media thread) and the seams tests plug fakes into (CallPort, startMedia).
//
// THREADING: signaling runs on the thread CallPort delivers stanzas on (the socket
// worker); Call's methods may be called from any thread. Events are emitted on the
// CallPort::schedule thread, one at a time, never under an engine lock, and never once
// close() has returned.
//
// Port of meowcaller engine.go @ c48c3e2 (Rajeh Taher, MIT), minus group calls; the
// answer's capability, the Opus <voip_settings> and codec negotiation follow
// whatsapp-rust src/voip/facade.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
#include <chrono>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "events.h"
#include "voip/call.h"
#include "voip/stanza.h"

namespace wa::voip {

class Call;
class Engine;  // call.cpp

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

// The socket as the call engine sees it. socket/calls.cpp adapts the real one; tests
// and fuzz_call_engine plug in a fake.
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

// One call.
class Call {
 public:
  [[nodiscard]] const std::string& id() const { return id_; }  // [0-9A-Za-z]{1,64}
  // Who we talk to: the callee's LID, or the caller's call-creator.
  [[nodiscard]] const std::string& peer() const { return peer_; }
  [[nodiscard]] bool incoming() const { return incoming_; }
  [[nodiscard]] bool video() const { return video_; }
  [[nodiscard]] CallPhase phase() const;
  [[nodiscard]] AudioCodec codec() const;  // follows the peer's capability
  [[nodiscard]] CallInfo info() const;

  // false: not in a phase where it applies (accept an outgoing call, a second answer, ...)
  bool answer();  // incoming, while ringing
  bool reject();  // incoming, before answer
  void hangup();
  void setMuted(bool muted);
  [[nodiscard]] bool muted() const;

  void setSource(std::shared_ptr<AudioSource> source);
  void setSink(std::shared_ptr<AudioSink> sink);
  [[nodiscard]] std::shared_ptr<AudioSource> source() const;
  [[nodiscard]] std::shared_ptr<AudioSink> sink() const;

  // ---- video (H.264 Annex B both ways; see VideoFrame) ----
  // One encoded access unit and how long it shows; any thread, never blocks. Dropped while
  // we are not sending; after startVideo(), a peer's acceptance, a lost packet at the peer or
  // a full queue, only an IDR goes out next (CallKeyframeRequest asks the encoder for one).
  void sendVideo(std::span<const uint8_t> annexB, std::chrono::microseconds duration);
  void setVideoSink(std::shared_ptr<VideoSink> sink);
  [[nodiscard]] std::shared_ptr<VideoSink> videoSink() const;
  void startVideo();  // a video call: (re)enable sending; an audio call: ask the peer to upgrade
  void stopVideo();
  void acceptVideo();  // the peer's upgrade request: receive its video (sending is startVideo())
  void rejectVideo();
  void setVideoOrientation(int quarterTurns);  // 0..3, our device's
  [[nodiscard]] bool sendingVideo() const;
  [[nodiscard]] bool receivingVideo() const;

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

  Call(std::weak_ptr<Engine> engine, std::string id, std::string peer, bool incoming, bool video);

 private:
  friend class Engine;

  const std::weak_ptr<Engine> engine_;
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
  // video
  // Only an IDR goes out next; `ask` says whether the encoder should hear of it
  // (always when `fresh`, else once until an IDR went out).
  void gateOnKeyframeLocked(bool& ask, bool fresh);
  bool localVideo_ = false, videoGate_ = false, remoteVideo_ = false, peerUpgrade_ = false;
  bool videoSession_ = false;  // video was negotiated: startVideo() re-enables instead of asking
  bool keyframeGate_ = true, keyframeAsked_ = false;
  int orientation_ = 0;
  std::deque<QueuedVideo> videoQueue_;
  std::shared_ptr<VideoSink> videoSink_;
};

// The engine's owner's handle. Destruction = close().
class CallEngine {
 public:
  // Hooks the port; events go to `ev`, which must outlive the engine.
  static std::shared_ptr<CallEngine> create(std::shared_ptr<CallPort> port, CallOptions opts, EventEmitter& ev);
  ~CallEngine();
  CallEngine(const CallEngine&) = delete;
  CallEngine& operator=(const CallEngine&) = delete;

  // Ends live calls silently (terminate sent, no event), stops their media, unhooks.
  void close();
  // Ends every live call with `reason`, emitting CallStateChanged{Ended} right here: for the
  // connection's end, when scheduled tasks no longer run. Call it on the stanza thread.
  void endAll(const std::string& reason);
  // target: a phone number, a PN JID or a LID. Blocks on USync / pre-keys; throws
  // WaError when the peer cannot be reached.
  std::shared_ptr<Call> dial(const std::string& target, bool video);
  [[nodiscard]] std::shared_ptr<Call> find(const std::string& callId) const;  // nullptr: unknown or ended

 private:
  explicit CallEngine(std::shared_ptr<Engine> e) : e_(std::move(e)) {}
  std::shared_ptr<Engine> e_;
};

}  // namespace wa::voip
