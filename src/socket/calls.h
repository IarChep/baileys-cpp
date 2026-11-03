#pragma once
#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string>

#include "socket/communities.h"
#include "voip/call.h"
#include "wa_error.h"

namespace wa::voip {
class CallEngine;
}

namespace wa::socket {

struct OfferCallOptions {
  bool video = false;
};

// 1:1 calls, the socket's top layer. With Config::calls.enabled an incoming call is
// Baileys' CallUpdate with status "offer" (already preaccepted: "our device rings");
// what follows comes as CallStateChanged / CallPeerMuted / CallVideoState /
// CallKeyframeRequest events (voip/call.h) on `ev`, and the application acts with the
// methods below by call id. Errors: 404 no live call with that id (unknown or ended),
// 409 not in a phase where it applies, 412 calls disabled. Any thread.
class CallsSocket : public CommunitiesSocket {
 public:
  CallsSocket(auth::Config cfg, auth::AuthState& auth);
  ~CallsSocket() override;
  CallsSocket(const CallsSocket&) = delete;
  CallsSocket& operator=(const CallsSocket&) = delete;

  // target: a phone number, a PN JID or a LID. Returns the call id; blocks on USync /
  // pre-keys.
  [[nodiscard]] std::expected<std::string, WaError> offerCall(const std::string& target, OfferCallOptions o = {});
  Result<void> acceptCall(const std::string& callId);  // incoming, while ringing
  // Baileys' rejectCall (callFrom: the CallUpdate's `from`); a call the engine tracks is
  // rejected through it when callFrom is that call's peer.
  Result<void> rejectCall(const std::string& callId, const std::string& callFrom);
  Result<void> terminateCall(const std::string& callId);  // hang up
  Result<void> setCallMuted(const std::string& callId, bool muted);
  // 16 kHz mono PCM in and out, on the call's media thread (voip/audio_io.h has WAV ones).
  Result<void> setCallAudio(const std::string& callId,
                                                          std::shared_ptr<voip::AudioSource> source,
                                                          std::shared_ptr<voip::AudioSink> sink);
  Result<void> setCallVideoSink(const std::string& callId,
                                                              std::shared_ptr<voip::VideoSink> sink);
  // A video call: (re)enable sending; an audio call: ask the peer to turn it into video.
  Result<void> startCallVideo(const std::string& callId);
  Result<void> stopCallVideo(const std::string& callId);
  // The peer's request to turn the call into video (CallVideoState upgradeRequested):
  // receive its video (sending is startCallVideo) / say no. Nothing is accepted otherwise.
  Result<void> acceptCallVideo(const std::string& callId);
  Result<void> rejectCallVideo(const std::string& callId);
  Result<void> setCallVideoOrientation(const std::string& callId, int quarterTurns);
  // One H.264 Annex B access unit and how long it shows; never blocks. Dropped while we
  // are not sending; after a CallKeyframeRequest only an IDR goes out next.
  Result<void> sendCallVideo(const std::string& callId, std::span<const uint8_t> annexB,
                                                           std::chrono::microseconds duration);
  [[nodiscard]] std::expected<voip::CallInfo, WaError> callInfo(const std::string& callId) const;

  // Internal (tests, tools): the engine, nullptr with calls disabled.
  [[nodiscard]] voip::CallEngine* callEngine() const { return calls_.get(); }

 private:
  std::shared_ptr<voip::CallEngine> calls_;
};

}  // namespace wa::socket
