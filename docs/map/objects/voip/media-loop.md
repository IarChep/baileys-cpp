---
type: object
cluster: voip
universe: live
status: verified
verified: 2026-12-20 @ 1bab8f1
entity: src/voip/media.h
description: A call's media thread - relay link, STUN keepalive, 60 ms audio, video, playout
---

# media-loop

The media of one call on its own thread: connects the relay link, keeps STUN alive, sends
60 ms audio frames and H.264 video, receives, and lays decoded audio on the RTP timeline
(`Playout`). Port of meowcaller `engine_media.go` and `audio_playout.go`.

## Why this shape

Media must keep a 60 ms cadence regardless of what the socket worker is doing, so it never
shares a thread with signaling. Destruction stops and joins it; from the media thread itself
(a sink that hangs up) it detaches instead.

## Shape

- Port note: `src/voip/media.h:2`, `src/voip/media.h:7`
- `startRelayMedia` (default `MediaStarter`, `std::jthread`): `src/voip/media.h:18`, `src/voip/media.h:21`
- `Playout`: `src/voip/media.h:23`, `src/voip/media.h:27`

## Connected to

- **owns:** [relay-link](relay-link.md), codec instances
- **owned-by:** [call-engine](call-engine.md)
- **joins:** [srtp-rtp](srtp-rtp.md), [audio-codecs](audio-codecs.md), [h264-video](h264-video.md), [calls-socket](calls-socket.md) sources and sinks
- **looks-like-but-is-not:** [wasocket](../connection/wasocket.md) threads

## If you change this

- **Hits:** `voip_media` tests (one is timing-sensitive under parallel load); call quality with real peers
- **Does not hit:** signaling stanzas

## Surfaces

| Surface | Role |
|---|---|
| `CallEngine` | starts it |

## See

- Source: `src/voip/media.h`, `src/voip/media.cpp`
