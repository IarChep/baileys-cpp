---
type: object
cluster: voip
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/voip/h264.h
description: H.264 for calls - Annex B, RFC 6184 packetization and reassembly; the app encodes/decodes
---

# h264-video

H.264 for WhatsApp video calls: Annex B splitting, RFC 6184 packetization (single NAL, FU-A,
STAP-A) and reassembly into access units. The library never encodes or decodes pixels.

## Why this shape

Leaving the codec to the app keeps the library small and lets it use the platform's hardware
encoder; the library's job is transport and loss handling (a lost packet asks for a keyframe
once). Ported from whatsapp-rust `h264.rs` with meowcaller's loss handling.

## Shape

- Port note: `src/voip/h264.h:2`, `src/voip/h264.h:7`
- `auHasIdr`, `packetizeAu`: `src/voip/h264.h:26`, `src/voip/h264.h:31`
- App-facing `VideoFrame`, `VideoSink`, `VideoState`: `src/voip/call.h:28`, `src/voip/call.h:35`, `src/voip/call.h:40`
- Raw Annex B recorder: `src/voip/audio_io.h:25`

## Connected to

- **owns:** nothing
- **owned-by:** [media-loop](media-loop.md)
- **joins:** [srtp-rtp](srtp-rtp.md), [calls-socket](calls-socket.md) (`setCallVideoSink`, `startCallVideo`)
- **looks-like-but-is-not:** video thumbnails ([media-helpers](../messages/media-helpers.md))

## If you change this

- **Hits:** `voip_h264`, `voip_media` (keyframe request); fuzz `fuzz_h264`
- **Does not hit:** audio

## Surfaces

| Surface | Role |
|---|---|
| apps | send and receive access units |

## See

- Source: `src/voip/h264.h`
