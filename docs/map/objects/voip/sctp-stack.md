---
type: object
cluster: voip
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/sctp/association.h
description: Own SCTP (RFC 9260) as a sans-I/O state machine, and WebRTC data channels on it
---

# sctp-stack

`src/sctp`: an SCTP association as a sans-I/O state machine (RFC 9260) and the WebRTC data
channel mux (RFC 8831/8832) on top, built as the static library `baileys_sctp`.

## Why this shape

The relay speaks SCTP over DTLS; usrsctp would bring threads and global state, so this is a
small stack the caller drives: callbacks run synchronously inside the calls that trigger them.
Passive by default, so a loopback pair can test both ends.

## Shape

- Contract and callbacks: `src/sctp/association.h:2`, `src/sctp/association.h:11`
- `Error`, `State`, `Ppid`, `SendOptions`, `Callbacks`: `src/sctp/association.h:38`, `src/sctp/association.h:47`, `src/sctp/association.h:57`
- Data channels: `src/sctp/datachannel.h:2`, `src/sctp/datachannel.h:43`, `src/sctp/datachannel.h:71`
- Build target: `CMakeLists.txt:52`, `CMakeLists.txt:55`

## Connected to

- **owns:** nothing outside itself
- **owned-by:** [relay-link](relay-link.md)
- **joins:** [fuzz-targets](../build/fuzz-targets.md)
- **looks-like-but-is-not:** usrsctp (optional reference in `BAILEYS_SCTP_REFERENCE_TESTS`, `cmake/BaileysConfig.cmake:20`)

## If you change this

- **Hits:** `tests/sctp/`; fuzz `fuzz_sctp_packet`, `fuzz_sctp_assoc`, `fuzz_sctp_pair`, `fuzz_dcep`
- **Does not hit:** anything outside VoIP

## Surfaces

| Surface | Role |
|---|---|
| `RelayChannel` | sole user |

## See

- Source: `src/sctp/`
