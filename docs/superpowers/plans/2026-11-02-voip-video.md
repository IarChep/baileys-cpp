# VoIP 1:1 Video Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 1:1 WhatsApp video calls in baileys-cpp — send the application's H.264 and hand it the peer's H.264, in calls that start as video or turn video on mid-call.

**Architecture:** H.264 stays opaque: a port of whatsapp-rust `wacore/src/voip/h264.rs` packetizes access units (RFC 6184) and reassembles them; video RTP is a second `MediaPipeline` stream (PT 97, video SSRC, WhatsApp's 12-byte extension); the existing media thread sends and receives it next to audio; the call engine gains the `<video state>` machine of meowcaller `engine.go`.

**Tech Stack:** C++23, existing `src/voip` (rtp, rtcp, keys, media, call, stanza), GoogleTest, libFuzzer. No new dependency.

**Spec:** `docs/superpowers/specs/2026-11-02-voip-video-design.md` (parent: `docs/superpowers/plans/2026-11-01-baileys-cpp-voip.md`).

## Global Constraints

- C++23, `namespace wa::voip`, the repo's `.clang-format`; no new library dependency; the library never encodes/decodes video.
- Port headers name the source and pin: whatsapp-rust `0d1373a8` (`h264.rs`, `rtp.rs`, `facade.rs`), meowcaller `c48c3e2` (`engine.go`, `rtp/h264.go`, `signaling/video.go`).
- Every intended integer wrap through `utils::wrappingAdd/Sub`; new `src/voip/*.cpp` listed in `baileys_integer_sanitize_sources`.
- Audio is never delayed or blocked by video; an audio-only call's wire traffic is unchanged.
- Per task: TDD in `build-dev` (GCC Debug) + full `ctest -E '^net$'` (GTEST_FILTER excluding `*ConnectsAndTransfersMediaThroughProxies`); video media tests also under TSan and ASan+UBSan. `tools/check.sh full` once at the end (it was stopped for this plan).
- Wire values: PT 97, clock 90 kHz, video SSRC = `deriveSsrc(callId, participantId(self), kSlotVideo)`, extension profile 0xdebe with exactly `30 mfi 51 bw bw 61 off off 91 ts ts 00`, mfi `0x08` = IDR, low 2 bits = rotation; single NAL ≤ 960 bytes, FU-A fragments ≤ 958 bytes split evenly; video offer capability `01 05 f7 09 e0 bb 53` (Opus: byte 5 & 0x7f → `3b`).

## Review Focus

1. **Encoder faster than the link / stalled sender** — `sendVideo` never blocks and never delays audio: bounded queue (8 AUs), overflow drops the oldest and requires an IDR before sending resumes, and fires the keyframe request. Test in Task 4 (`VideoQueueOverflowRequiresKeyframe`).
2. **Packet loss mid-frame** — the receiver hands no corrupt AU up; it drops until the next IDR and sends one PLI (not one per packet). Test in Task 4 (`LostVideoPacketAsksForKeyframeOnce`).
3. **Reordered packets on the unordered data channel** — a late packet of an already-closed AU is discarded, not glued to the next one. Test in Task 1 (`LatePacketOfClosedAccessUnitIgnored`).
4. **Video from a stranger / for an ended call** — a `<video>` stanza still gets its typed ack but changes nothing unless it comes from the call's peer. Test in Task 3 (`StrangerVideoStateIgnored`).
5. **Annex B oddities from real encoders** — 3- and 4-byte start codes, AUD and leading SEI, trailing zero bytes, an AU of only SPS/PPS: packetization follows whatsapp-rust exactly. Test in Task 1 (`PacketizeDropsAudAndLeadingSei`, `SplitAnnexBStartCodes`).

---

### Task 1: H.264 packetization and reassembly

**Files:** Create `src/voip/h264.h/.cpp`, `tests/voip/test_voip_h264.cpp`, `tests/fuzz/fuzz_h264.cpp` (+ corpus, `targets.txt` line `h264 src/voip/h264`); Modify `CMakeLists.txt`, `tests/CMakeLists.txt`, `tests/fuzz/CMakeLists.txt`.

**Interfaces — Produces:**
- `std::vector<std::span<const uint8_t>> splitAnnexB(std::span<const uint8_t>)` (3/4-byte start codes, trailing zeros trimmed); `uint8_t nalType(std::span<const uint8_t>)`; `bool auHasIdr(std::span<const uint8_t>)`.
- `std::vector<Bytes> packetizeAu(std::span<const uint8_t> annexB)` — whatsapp-rust `packetize_au`: AUD dropped, SEI dropped before the first VCL NAL, VCL NAL ≤ 960 single else FU-A (`ceil(len-1 / 958)` fragments, sizes differ by ≤ 1), non-VCL NALs aggregated into STAP-A while ≤ 960 (indicator F = OR, NRI = max).
- `class H264Depacketizer { struct Result { std::optional<Bytes> accessUnit; uint32_t timestamp; bool keyframeNeeded; }; Result push(uint16_t seq, uint32_t timestamp, bool marker, std::span<const uint8_t> payload); }` — single/STAP-A/FU-A in; AU completes on marker or when a newer timestamp starts; a sequence gap drops the partial NAL/AU and sets keyframe-needed (reported once per gap: `keyframeNeeded` true only on the transition); while needed, only AUs with an IDR are returned; packets of a timestamp older than the open/last AU are dropped; AU cap 4 MiB. (Media time offset handling of whatsapp-rust: not ported — `ponytail:` comment, add if two pictures on one timestamp show up live.)
- `class AccessUnitSplitter { std::vector<Bytes> push(std::span<const uint8_t> byteStream); std::optional<Bytes> flush(); }` — cuts a raw Annex B stream (file, ffmpeg pipe) into AUs: at an AUD, or at a VCL NAL whose `first_mb_in_slice` is 0 (first payload bit set) after a VCL NAL of the current AU.

- [ ] **Step 1: Failing tests** — ports of meowcaller `rtp/h264_test.go` and whatsapp-rust `h264.rs` tests (packetize/depacketize round trip of SPS+PPS+IDR+slices byte-identical, FU-A boundaries and even split, STAP-A aggregation, depacketize STAP-A/FU-A), plus `SplitAnnexBStartCodes`, `PacketizeDropsAudAndLeadingSei`, `LatePacketOfClosedAccessUnitIgnored`, `GapDropsUntilIdrAndReportsOnce`, `AccessUnitSplitterCutsAtNewPicture` (file of 3 AUs written in chunks of 7 bytes → the same 3 AUs).
- [ ] **Step 2: Run** `./build-dev/tests/test_voip_h264` — FAIL (no target).
- [ ] **Step 3: Implement** in `src/voip/h264.cpp`.
- [ ] **Step 4: Run** — PASS; `fuzz_h264` (depacketizer on FuzzedDataProvider-scripted seq/ts/marker/payload; invariant: every returned AU re-splits into NALs each ≤ 4 MiB, and packetize→depacketize of any returned AU returns it byte-identical) 5 min, 0 findings; corpus minimised.
- [ ] **Step 5: Commit** `voip: H.264 packetization and reassembly (port of whatsapp-rust h264.rs)`.

### Task 2: Video RTP header and stream

**Files:** Modify `src/voip/rtp.h/.cpp`, `tests/voip/test_voip_rtp.cpp`.

**Interfaces — Produces:**
- `inline constexpr uint8_t kPayloadTypeH264 = 97; inline constexpr uint32_t kVideoClockRate = 90000; inline constexpr uint8_t kVideoFrameInfoIdr = 0x08;`
- `struct VideoRtpExtension { uint8_t mediaFrameInfo; uint16_t initialBandwidth; int16_t shortOffset; uint16_t transportSequence; };` `Bytes encodeVideoExtension(const VideoRtpExtension&)` (12 bytes, into `RtpHeader::extData` with `extProfile = 0xdebe`); `std::optional<VideoRtpExtension> parseVideoExtension(const RtpHeader&)` (exact layout else nullopt); `int videoRotation(uint8_t mediaFrameInfo)` (low 2 bits).
- `class VideoRtpStream { VideoRtpStream(uint32_t ssrc); RtpHeader next(bool lastInAu, uint8_t mediaFrameInfo, uint32_t strideTicks); }` — seq from 1, transport sequence from 0, timestamp from 0 advanced by `strideTicks` after the AU's last packet (stride from the frame duration, `round(us * 90 / 1000)`, 0 → 6000).
- A second `MediaPipeline(callKey, self, peer, videoSsrc, 0)` protects video with `protectRtp` (its own ROC); no change to MediaPipeline needed.

- [ ] **Step 1: Failing tests** `VoipRtp.AndroidVideoHeaderMatchesKat` (header from `rtp_kats.json:androidVideoHeader28`: marker set, seq 1, ts 0x0001bdc8, ssrc 0x49c5fb8c, mfi 0x09, offset 29, tseq 0x0c3f → exact 28 bytes; parse back equal), `VoipRtp.VideoStreamSequencing` (3 packets of an IDR AU share ts and mfi, marker only on the last, tseq 0..2, next AU ts += stride), `VoipRtp.VideoRoundTripThroughPipeline` (protect with video pipeline A, unprotect with B).
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5: Commit** `voip: video RTP header extension and stream`.

### Task 3: Video signaling and the Call API

**Files:** Modify `src/voip/call.h/.cpp`, `src/voip/stanza.h/.cpp` (`kCapabilityVideoOffer = {01 05 f7 09 e0 bb 53}`, `kCapabilityOpusVideoOffer = {… 3b 53}`), `tests/voip/test_voip_call.cpp`, `tests/fuzz/fuzz_call_engine.cpp`.

**Interfaces — Produces (consumed by Task 4):**
```cpp
struct VideoFrame { std::span<const uint8_t> annexB; uint32_t rtpTimestamp; int rotation; bool keyframe; };
struct VideoSink { virtual ~VideoSink() = default; virtual void write(const VideoFrame&) = 0; };
struct VideoState { bool peerSending; bool upgradeRequested; int orientation; int raw; };
// Call additions:
void sendVideo(std::span<const uint8_t> annexB, std::chrono::microseconds duration);  // queue, never blocks
void setVideoSink(std::shared_ptr<VideoSink>); std::shared_ptr<VideoSink> videoSink() const;
void startVideo(); void stopVideo(); void acceptVideo(); void rejectVideo(); void setVideoOrientation(int);
bool sendingVideo() const; bool receivingVideo() const;
void setOnVideoState(std::function<void(const VideoState&)>);
void setOnKeyframeRequest(std::function<void()>);
// for the media thread (public, documented "media side"):
struct QueuedVideo { Bytes annexB; uint32_t strideTicks; bool idr; };
std::optional<QueuedVideo> takeVideo();      // empty while not sending; IDR gate applied here
int videoOrientation() const;
void requestKeyframe();                      // peer PLI / queue overflow: gate on IDR + onKeyframeRequest via the worker
void peerVideoSeen();                        // first video AU: receivingVideo() true
```
Rules (port of `engine.go` `transitionVideo`, `setVideoEnabled`, `onVideoStanza`):
- `call(target, true)`: offer `<video>` + video capability (policy-dependent blob); sending and receiving on from the start. Incoming offer with `<video>`: `video()` true; preaccept with `<video>` and capability `kCapabilityOffer` (Opus: `kCapabilityOpusOffer`); accept with `<video>`, no capability (already).
- `startVideo()` on an audio call: send state 11 with `dec="H264"` and `device_orientation`, sending gated until the peer's 4 (accept) or 1; 5/8 ungate and stop. On a video call: state 1 + `dec="H264"`.
- Peer 3/11: `upgradeRequested` → `onVideoState`; with no listener, `acceptVideo()` automatically. `acceptVideo()`: state 4 with `dec`; if we are not sending, first state 6 (meowcaller order). `rejectVideo()`: state 5.
- Peer 1 → `peerSending`; 0/6 → not; peer 4 → we send state 1 with orientation 0 and start sending (IDR first).
- `stopVideo()`: state 6, sending off. `setVideoOrientation(r)`: state 1 with `device_orientation` when sending.
- A `<video>` stanza always gets the typed ack; its state applies only if `authorized()` for the call.
- Sending gate: after enable, peer accept, queue overflow or `requestKeyframe()`, `takeVideo()` skips non-IDR AUs (and fires `onKeyframeRequest` once per gate).

- [ ] **Step 1: Failing tests** (fake server): `VideoOfferShape` (child order `audio audio video net capability enc encopt device-identity`, blob `…bb 53`), `AnswerVideoOffer` (preaccept/accept have `<video>`, preaccept blob `kCapabilityOffer`), `UpgradeRequestedByUsAcceptedByPeer` (11 sent; `takeVideo()` empty until peer 4; then state 1 sent; first AU taken only if IDR), `UpgradeRejectedByPeerStopsSending`, `PeerUpgradeAutoAcceptedWithoutListener` (sends 6 then 4), `PeerUpgradeWaitsForApp` (listener set: nothing sent until `acceptVideo()`; `rejectVideo()` → 5), `StopVideoSendsStateSix`, `OrientationChangeSendsState`, `StrangerVideoStateIgnored`, `VideoQueueOverflowRequiresKeyframe` (9 non-IDR AUs queued → 8 kept → oldest dropped, gate on, `onKeyframeRequest` fired once, next non-IDR not taken). `fuzz_call_engine` gets `<video state=N>` stanzas and the video user actions.
- [ ] **Step 2–4:** FAIL → implement → PASS (+ fuzz_call_engine 3 min, 0 findings).
- [ ] **Step 5: Commit** `voip: video signaling and the Call video API`.

### Task 4: Video in the media loop

**Files:** Modify `src/voip/media.cpp`, `tests/voip/test_voip_media.cpp`.

**Interfaces — Consumes:** Tasks 1–3. **Behaviour:**
- Send: each loop turn takes at most one queued AU → `packetizeAu` → `VideoRtpStream::next` (mfi = IDR flag | rotation) → video pipeline `protectRtp` → channel; never more than one AU per turn, so audio deadlines hold.
- Receive: RTP with PT 97 → video pipeline `unprotect` → `H264Depacketizer` → `VideoSink::write` (rotation from the extension, keyframe = `auHasIdr`) + `peerVideoSeen()`; `keyframeNeeded` → PLI (`buildPli(videoSsrc, peerVideoSsrc, true)` via SRTCP), at most one per 500 ms.
- RTCP: SR+SDES for the video SSRC with the profile bit, every 1.5 s once video was sent; inbound `requestsKeyframe(plain, ourVideoSsrc)` → `call->requestKeyframe()`.
- Rekey also rekeys the video pipeline.

- [ ] **Step 1: Failing tests**: `VoipMedia.LoopbackVideoBothWaysWithAudio` (two calls with video on, 30 synthetic AUs each way — IDR every 10, sizes 50 B..20 KB — arrive byte-identical and in order, rotation carried; audio tone correlation still ≥ 0.8), `LostVideoPacketAsksForKeyframeOnce` (fake relay drops one video packet: the broken AU and following non-IDR AUs are not delivered, exactly one PLI reaches the sender, `onKeyframeRequest` fires, delivery resumes at the next IDR), `PeerPliReachesTheApplication`, TSan `VoipTsan.SendVideoAndSwapVideoSinkDuringCall` (1000 iterations).
- [ ] **Step 2–4:** FAIL → implement → PASS under GCC, TSan and ASan+UBSan.
- [ ] **Step 5: Commit** `voip: video in the media loop`.

### Task 5: Example, recorder, docs

**Files:** Modify `src/voip/audio_io.h/.cpp` (`std::shared_ptr<VideoSink> annexBRecorder(const std::filesystem::path&)`: appends each AU), `examples/call_bot.cpp`, `README.md`, `tests/voip/test_voip_media.cpp`, the parent plan (Task 12 → done, pointing here).

- [ ] **Step 1: Failing test** `AudioIo.AnnexBRecorderWritesAccessUnits` (two AUs written → file equals their concatenation).
- [ ] **Step 2: Implement**; `call_bot`: `--video FILE.h264|-` (`-` = stdin, e.g. `ffmpeg -f v4l2 -i /dev/video0 -c:v libx264 -profile:v baseline -tune zerolatency -g 30 -bsf:v h264_mp4toannexb -f h264 -`), frames cut by `AccessUnitSplitter`, paced at `--fps N` (default 15), looping a file; dials with video / answers with video / accepts upgrades; records the peer to `peer-<id>.h264`; prints keyframe requests (a file source restarts at its first IDR).
- [ ] **Step 3: README** "Calls (VoIP)": video section (API, the ffmpeg pipe, not-done list updated).
- [ ] **Step 4: Run** full ctest + build examples; then `tools/check.sh full` in the background.
- [ ] **Step 5: Commit** `voip: video in examples/call_bot, Annex B recorder, README`. Live check (maintainer): phone calls the bot with video, sees the camera; the bot records the phone's video; and a mid-call upgrade both ways.

## Self-review notes
- Spec coverage: both directions (T4), both start modes (T3), encoded in/out (T1, T3 API, T5 recorder), cross-platform (no platform code), keyframe callback (T3/T4), PLI on loss (T1/T4), stranger rule (T3), offer blob decision (T3), auto-accept decision (T3), call_bot video (T5), verification list (T1–T5).
- Names consistent: `packetizeAu`, `H264Depacketizer::push`, `VideoRtpStream::next`, `takeVideo`, `requestKeyframe`, `peerVideoSeen`, `VideoSink::write(const VideoFrame&)`.
