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
  [[nodiscard]] std::expected<void, WaError> acceptCall(const std::string& callId);  // incoming, while ringing
  // Baileys' rejectCall (callFrom: the CallUpdate's `from`); a call the engine tracks is
  // rejected through it when callFrom is that call's peer.
  [[nodiscard]] std::expected<void, WaError> rejectCall(const std::string& callId, const std::string& callFrom);
  [[nodiscard]] std::expected<void, WaError> terminateCall(const std::string& callId);  // hang up
  [[nodiscard]] std::expected<void, WaError> setCallMuted(const std::string& callId, bool muted);
  // 16 kHz mono PCM in and out, on the call's media thread (voip/audio_io.h has WAV ones).
  [[nodiscard]] std::expected<void, WaError> setCallAudio(const std::string& callId,
                                                          std::shared_ptr<voip::AudioSource> source,
                                                          std::shared_ptr<voip::AudioSink> sink);
  [[nodiscard]] std::expected<void, WaError> setCallVideoSink(const std::string& callId,
                                                              std::shared_ptr<voip::VideoSink> sink);
  // A video call: (re)enable sending; an audio call: ask the peer to turn it into video.
  [[nodiscard]] std::expected<void, WaError> startCallVideo(const std::string& callId);
  [[nodiscard]] std::expected<void, WaError> stopCallVideo(const std::string& callId);
  // The peer's request to turn the call into video (CallVideoState upgradeRequested):
  // receive its video (sending is startCallVideo) / say no. Nothing is accepted otherwise.
  [[nodiscard]] std::expected<void, WaError> acceptCallVideo(const std::string& callId);
  [[nodiscard]] std::expected<void, WaError> rejectCallVideo(const std::string& callId);
  [[nodiscard]] std::expected<void, WaError> setCallVideoOrientation(const std::string& callId, int quarterTurns);
  // One H.264 Annex B access unit and how long it shows; never blocks. Dropped while we
  // are not sending; after a CallKeyframeRequest only an IDR goes out next.
  [[nodiscard]] std::expected<void, WaError> sendCallVideo(const std::string& callId, std::span<const uint8_t> annexB,
                                                           std::chrono::microseconds duration);
  [[nodiscard]] std::expected<voip::CallInfo, WaError> callInfo(const std::string& callId) const;

  // Internal (tests, tools): the engine, nullptr with calls disabled.
  [[nodiscard]] voip::CallEngine* callEngine() const { return calls_.get(); }

 private:
  std::shared_ptr<voip::CallEngine> calls_;
};

}  // namespace wa::socket
