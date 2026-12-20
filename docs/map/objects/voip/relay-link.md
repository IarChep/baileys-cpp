---
type: object
cluster: voip
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/voip/relay.h
description: UDP to a WhatsApp relay, DTLS client, SCTP data channel, STUN over it
---

# relay-link

`RelayChannel`: the media link to a WhatsApp relay as WA Web and whatsapp-rust build it, UDP,
then DTLS as the client, then an SCTP association with one data channel; STUN allocate and
pings run over that channel.

## Why this shape

Single-threaded and sans-I/O below it: the SCTP stack moves only inside `send()` and
`recv()`, so one media thread drives everything and nothing needs locks. The relay is always
the DTLS server; the server role exists for loopback tests.

## Shape

- Layering and threading: `src/voip/relay.h:2`, `src/voip/relay.h:7`
- `RelayChannel`, `connect`, `send`: `src/voip/relay.h:24`, `src/voip/relay.h:27`, `src/voip/relay.h:40`
- UDP socket: `src/voip/relay.cpp:34`
- DTLS: `src/voip/dtls.h:2`, `src/voip/dtls.h:19`; send path `src/voip/dtls.cpp:112`
- STUN (WASM-flavour Allocate, integrity, fingerprint): `src/voip/stun.h:2`, `src/voip/stun.h:35`

## Connected to

- **owns:** the UDP fd, DTLS session, SCTP association
- **owned-by:** [media-loop](media-loop.md)
- **joins:** [socket-backends](../net/socket-backends.md) (UDP), [sctp-stack](sctp-stack.md), [crypto](../core/crypto.md) (`initPsaOnce`)
- **looks-like-but-is-not:** [tls-stream](../net/tls-stream.md) (TCP TLS for the WebSocket)

## If you change this

- **Hits:** `voip_relay`, `voip_stun` tests; fuzz `fuzz_stun`, `fuzz_dcep`
- **Does not hit:** [net-connect](../net/net-connect.md)

## Surfaces

| Surface | Role |
|---|---|
| media thread | sole user |

## See

- Source: `src/voip/relay.h`, `src/voip/dtls.h`, `src/voip/stun.h`
