---
type: process
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
description: Offer or accept a call through relay and media threads to terminate
consumes:
  - ../objects/voip/call-engine.md
  - ../objects/signal/signal-repository.md
produces:
  - ../objects/voip/media-loop.md
---

# place-call

A 1:1 call goes from offer to running media to terminate.

## Input → Movement → Output

Input: `offerCall(jid)` or an incoming `<offer>`. Movement: the engine sends the offer with the call key Signal-encrypted per device, handles preaccept/accept and relay info, then starts the media thread, which connects to the relay (UDP, DTLS, SCTP, STUN) and exchanges SRTP audio/video. Output: `CallUpdate` events, audio and video to the app's sinks, and a terminate stanza at the end.

## Why this shape

The offer's child order and codec capability decide whether Android/iOS peers answer at all; media starts only once both the call key and a relay are known, on its own thread so signaling never blocks the 60 ms cadence.

## Steps

1. `offerCall`: `src/socket/calls.cpp:131`; `dial`: `src/voip/call.cpp:90`.
2. Call key per device through Signal: `src/socket/calls.cpp:66`; offer stanza: `src/voip/stanza.h:59`.
3. Incoming offer and accept: `src/voip/call.cpp:445`, `src/voip/call.cpp:519`; relay: `src/voip/call.cpp:545`.
4. Media start: `src/voip/call.cpp:625`, `src/voip/call.cpp:644`, `src/voip/media.h:21`.
5. End: `src/voip/call.cpp:186`, `src/voip/call.cpp:699`.

## If you change this

- **Hits:** `tests/voip/` (`voip_call`, `voip_media`); `examples/call_bot.cpp`; live calls
- **Does not hit:** messaging

## Surfaces

| Surface | Role |
|---|---|
| apps | call API on `CallsSocket`, `CallUpdate` |

## See

- Objects: [calls-socket](../objects/voip/calls-socket.md), [call-engine](../objects/voip/call-engine.md), [media-loop](../objects/voip/media-loop.md), [relay-link](../objects/voip/relay-link.md), [srtp-rtp](../objects/voip/srtp-rtp.md), [audio-codecs](../objects/voip/audio-codecs.md)
- Source: `src/voip/call.cpp`
