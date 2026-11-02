# baileys-cpp VoIP: 1:1 video calls — design

Task 12 of `docs/superpowers/plans/2026-11-01-baileys-cpp-voip.md`, worked out with the
maintainer on 2026-11-02. Builds on the audio stack of Tasks 0–11 (`src/voip/`).

## Why

The maintainer's main use is **a bot that streams a live camera** into a WhatsApp call and
**receives the other side's video** to show and save. Success, in their words: *they call the
bot from their phone, see the bot's camera, and at the same time the bot gets their phone's
video.*

## Goals

1. **Both ways at once**: we send video and receive the peer's, in the same call.
2. **Both ways to start** (maintainer): a call that is video from the start (outgoing
   `call(target, true)`, or answering an incoming video offer), and turning video on in the
   middle of an audio call — we ask the peer, or the peer asks us.
3. **Encoded in, encoded out** (maintainer): the application captures and encodes (ffmpeg,
   GStreamer, a hardware encoder — any OS) and hands the library **H.264 Annex B access
   units**; incoming video is handed back as **H.264 Annex B access units**. The application
   shows and/or saves them.
4. **Cross-platform** (maintainer): nothing platform-specific; the library never touches a
   camera, a screen or a codec library for video.

## Non-goals

Camera capture, video encoding/decoding, rendering; codecs other than H.264; group video,
screen sharing, reactions (Task 13); bitrate adaptation / congestion control beyond what the
relay does (add when a live call shows a need).

## Anti-goals

- A new library dependency (the project rule; H.264 stays opaque bytes).
- Any regression of audio: video work never delays or blocks the audio frames, and an
  audio-only call behaves exactly as today.
- Video that "works in tests" but does not render on Android: the wire format follows what
  rendered live upstream (see Decisions).

## Constraints (unchanged from the parent plan)

C++23, `namespace wa::voip`, `net::sock` only, crypto through `crypto/cipher.h`, every wrap
through `wrappingAdd/Sub`, key material wiped, ASan/UBSan/TSan clean, a fuzz target for
every parser of wire data, every builder pinned by an upstream vector where one exists.
Port headers name the source file and commit (meowcaller `c48c3e2`, whatsapp-rust
`0d1373a8`).

## What gets built

### Wire (port of meowcaller `rtp/h264.go`, `rtp/rtp.go` video parts)
- **Send**: an access unit → NAL units (Annex B split) → RTP payloads: single NAL, FU-A
  for NALs larger than the payload budget, STAP-A for small parameter sets; marker on the
  last packet of the AU; 90 kHz timestamps from the caller's frame duration.
  Payload budget fits the relay channel's MTU (1191) after SRTP/WARP/extension overhead.
- **RTP**: payload type 97, the video SSRC (slot 2 of `deriveSsrc`), the 0xdebe header
  extension WhatsApp sends with video (orientation, pinned by `rtp_kats.json:
  androidVideoHeader28`), its own sequence/ROC state, protected with the same per-participant
  E2E-SRTP + WARP keys as audio (a second `MediaPipeline` stream).
- **Receive**: unprotect, depacketize (single / FU-A / STAP-A), assemble access units by
  marker and timestamp; a sequence gap drops the broken AU and asks for a keyframe (PLI,
  rate-limited, whatsapp-rust PR #1024 behaviour) instead of handing corrupt video up.
- **RTCP**: SR+SDES for the video SSRC with the WhatsApp profile bit (meowcaller
  `newMediaSrtcpSender(..., true)`); a PLI/FIR from the peer for our video SSRC
  (`requestsKeyframe`, already ported) reaches the application as a keyframe request.

### Signaling (port of meowcaller `engine.go` `transitionVideo`, `setVideoEnabled`,
`onVideoStanza`, `signaling/video.go`; builders/acks already exist from Task 6)
- Video offer: `<video>` child + capability `01 05 f7 09 e0 bb 53` (Opus policy clears bit 31
  as for audio).
- Answering a video offer: video preaccept and accept (`<video>` children; accept carries no
  `<capability>` — already so), media sends and receives video.
- Mid-call: we request an upgrade (state 11 + `dec`), the peer accepts (4) / rejects (5) /
  cancels (8); the peer requests, the application accepts or rejects; either side stops (6) or
  toggles (0/1); orientation changes. Typed `<video>` acks stay as today.
- Only the call's peer may change its video state (same rule as the other call stanzas).

### API (shape; names may move during planning)
```cpp
struct VideoFrame { std::span<const uint8_t> annexB; uint32_t rtpTimestamp; int orientation; bool keyframe; };
struct VideoSink { virtual ~VideoSink() = default; virtual void write(const VideoFrame&) = 0; };  // media thread

class Call {  // additions
  void sendVideo(std::span<const uint8_t> annexB, std::chrono::microseconds duration);  // any thread
  void setVideoSink(std::shared_ptr<VideoSink>);
  void startVideo();   // audio call -> ask the peer; video call -> (re)enable sending
  void stopVideo();
  void acceptVideo();  void rejectVideo();             // the peer's upgrade request
  void setVideoOrientation(int quarterTurns);          // 0..3
  bool sendingVideo() const; bool receivingVideo() const;
  void setOnVideoState(std::function<void(const VideoState&)>);  // peer on/off, upgrade asked, orientation
  void setOnKeyframeRequest(std::function<void()>);              // make the encoder send an IDR
};
std::shared_ptr<VideoSink> annexBRecorder(const std::filesystem::path&);  // "save": raw .h264
```
`sendVideo` copies the AU into a small bounded queue for the media thread; when the queue
is full the oldest frames are dropped and a keyframe is requested, so a fast or stalled
encoder never delays audio. `examples/call_bot` gets a video mode: an `.h264` file (or
stdin, e.g. piped from ffmpeg reading a camera) as the source, the peer's video recorded to
`peer-<id>.h264`.

## Decisions taken

- **Maintainer**: camera streaming is the main case; encoded H.264 in and out; both start
  modes; cross-platform; done = the phone test above.
- **Mine, from evidence**: video offer capability `…bb 53` (whatsapp-rust: meowcaller's
  `…fa 13` "left Android callees answering a call whose video never rendered"); a video
  callee preaccepts with `kCapabilityOffer` (whatsapp-rust `answer_preaccept_capability`).
- **Mine**: an incoming upgrade request goes to `onVideoState`; the application calls
  `acceptVideo()`/`rejectVideo()`. With no `onVideoState` listener set, the request is
  accepted automatically (a bot that set a video source wants video). Change if wrong.
- **Mine**: H.264 only; packetization mode 1 (FU-A/STAP-A), as WhatsApp sends.

## Left to the planner/builder

FU-A payload size, the PLI rate limit, the AU queue depth, the exact transition table from
`engine.go`, which upstream tests to port one-for-one (meowcaller `rtp/h264_test.go`,
`signaling/video_test.go`, `engine_lifecycle_test.go` video cases).

## How it is verified

- KATs: `androidVideoHeader28`; ports of `h264_test.go` and the video signaling tests.
- Loopback relay call (existing in-test relay): two media instances exchange video both ways
  while audio flows; every AU sent arrives byte-identical; a dropped packet yields a PLI and
  no corrupt AU.
- Fake-server signaling tests: video offer shape, answering a video offer, upgrade
  request/accept/reject/cancel both directions, stop, orientation, stranger's `<video>` ignored.
- Fuzz target `fuzz_h264` (depacketizer + AU assembler on arbitrary packets); the existing
  `fuzz_call_engine` gains video stanzas. TSan: `sendVideo` / `setVideoSink` from user threads
  during a call; ASan/UBSan.
- **Live (maintainer)**: the phone test above, with Android and iPhone; also an incoming
  upgrade mid-call.
