---
type: object
cluster: voip
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/voip/call_engine.h
description: The call engine - 1:1 signaling (offer/preaccept/accept/transport/terminate), call keys, stanzas
---

# call-engine

`voip::CallEngine` (internal): the signaling of 1:1 calls, ported from meowcaller
`engine.go` (group calls left out), plus the stanza builders.

## Why this shape

Signaling runs on whichever thread `CallPort` delivers stanzas on and never under an engine
lock while calling out, so the socket's worker cannot deadlock with call callbacks. Media is
started through a `MediaStarter` so tests can run calls without UDP. Stanza child order is
load-bearing: the server answers 439 otherwise.

## Shape

- Port note and threading: `src/voip/call_engine.h:2`, `src/voip/call_engine.h:6`, `src/voip/call_engine.h:11`
- `MediaParams`, `CallMedia`: `src/voip/call_engine.h:35`, `src/voip/call_engine.h:51`; `MediaStarter`: `src/voip/call.h:49`
- `CallPort` (socket side), `Call`, `CallEngine`: `src/voip/call_engine.h:60`, `src/voip/call_engine.h:81`, `src/voip/call_engine.h:163`
- Stanzas (`buildOffer`, `buildAccept`, ...; order matters): `src/voip/stanza.h:6`, `src/voip/stanza.h:59`
- Key schedule (call key -> per-participant SRTP): `src/voip/keys.h:2`

## Connected to

- **owns:** calls, their [media-loop](media-loop.md)
- **owned-by:** [calls-socket](calls-socket.md)
- **joins:** [signal-repository](../signal/signal-repository.md) (the call key travels Signal-encrypted), [srtp-rtp](srtp-rtp.md), [binary-node](../binary/binary-node.md)
- **looks-like-but-is-not:** [media-loop](media-loop.md) (media runs on its own thread)

## If you change this

- **Hits:** `tests/voip/` (`voip_stanza`, `voip_call`); fuzz `fuzz_call_engine`, `fuzz_call_stanza`; live calls with Android/iOS peers (offer order, codec choice)
- **Does not hit:** [sctp-stack](sctp-stack.md)

## Surfaces

| Surface | Role |
|---|---|
| `CallsSocket` | sole owner |

## See

- Source: `src/voip/call_engine.h`, `src/voip/call.cpp`, `src/voip/stanza.h`
