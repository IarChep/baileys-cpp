---
type: object
cluster: voip
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: src/socket/calls.h
description: CallsSocket - the top layer; offer/accept/reject/terminate calls, audio and video I/O
---

# calls-socket

`CallsSocket` is the top of the layer chain (`WASocketFull`): it places and answers 1:1
audio/video calls, which Baileys does not do (Baileys only sees call offers).

## Why this shape

Calls are not in Baileys, so the API follows Baileys' event style (`CallUpdate` with status
"offer") and leaves media I/O to the application: PCM sources/sinks and H.264 access units in
and out. The engine is internal and shared, so the socket only forwards call stanzas to it.

## Shape

- `OfferCallOptions`, contract with the app: `src/socket/calls.h:18`, `src/socket/calls.h:23`
- `CallsSocket`: `src/socket/calls.h:28`
- `offerCall`, `acceptCall`, `rejectCall`, `terminateCall`, `setCallMuted`: `src/socket/calls.h:37`, `src/socket/calls.h:38`, `src/socket/calls.h:41`
- Audio and video: `setCallAudio`, `setCallVideoSink`, `startCallVideo`: `src/socket/calls.h:45`, `src/socket/calls.h:48`, `src/socket/calls.h:51`
- Engine: `src/socket/calls.h:65`, `src/socket/calls.h:68`
- Public call types (phases, audio/video interfaces): `src/voip/call.h:16`; WAV/PCM helpers `src/voip/audio_io.h:15`

## Connected to

- **owns:** [call-engine](call-engine.md)
- **owned-by:** [socket-layers](../connection/socket-layers.md) (top)
- **joins:** [messages-recv-socket](../messages/messages-recv-socket.md) (call stanzas), [event-bus](../connection/event-bus.md)
- **looks-like-but-is-not:** `MessagesRecvSocket::rejectCall` (the Baileys-level reject)

## If you change this

- **Hits:** `tests/voip/` call tests (`voip_call`, `voip_media`); `examples/call_bot.cpp`; [place-call](../../processes/place-call.md)
- **Does not hit:** messaging layers

## Surfaces

| Surface | Role |
|---|---|
| apps | call API and `CallUpdate` events |

## See

- Source: `src/socket/calls.h`, `src/voip/call.h`
