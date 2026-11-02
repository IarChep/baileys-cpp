#pragma once
// The media of a 1:1 audio call, one thread per call: the relay link (UDP, DTLS,
// SCTP), the STUN allocate + ping keepalive, 60 ms audio frames out through the
// negotiated encoder and E2E-SRTP, SRTCP sender reports, and inbound RTP through
// the codec probe and decoder into a timeline-aligned playout for the sink.
//
// Port of meowcaller engine_media.go (runMedia, 1:1 audio) and audio_playout.go
// @ c48c3e2 (Rajeh Taher, MIT).
#include <cstdint>
#include <deque>
#include <memory>
#include <span>

#include "voip/call_engine.h"

namespace wa::voip {

// The engine's default MediaStarter: runs the media on its own std::jthread.
// Destroying the result stops and joins it (from the media thread itself, e.g. a
// sink that hangs up, it detaches instead).
[[nodiscard]] std::unique_ptr<CallMedia> startRelayMedia(MediaParams params);

// Lays decoded packets on the RTP timeline: each one spans up to the next one's
// timestamp, a short packet padded with silence (up to a frame; a lost packet is
// not stretched over), an overlap cut. Writes kAudioFrameSamples frames once two
// are buffered; a repeat or a jump of more than 2 s starts over.
class Playout {
 public:
  void push(uint32_t timestamp, std::span<const float> pcm, AudioSink* sink);

 private:
  std::deque<float> fifo_;
  std::vector<float> pending_;  // the last packet, placed when the next one shows its length
  uint32_t pendingTs_ = 0;
  bool havePending_ = false, started_ = false;
};

}  // namespace wa::voip
