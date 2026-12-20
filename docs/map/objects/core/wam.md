---
type: object
cluster: core
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: src/wam/wam.h
description: WAM analytics buffers (encodeWAM) sent with sendWAMBuffer
---

# wam

WhatsApp's analytics ("WAM") binary encoding, a port of `Baileys/src/WAM`.

## Why this shape

The event and global tables are generated from Baileys' `WAM/constants.ts`, not written by
hand, so names and ids track upstream; encoding throws on an unknown name exactly as Baileys does.

## Shape

- `EventInput`, `BinaryInfo`, `encodeWAM`: `src/wam/wam.h:19`, `src/wam/wam.h:33`
- Generated tables (`constants.cpp`): `src/wam/wam.h:35`; generator `tests/interop/gen_wam_constants.mjs`
- Sent by `WASocket::sendWAMBuffer`: `src/socket/socket.h:190`

## Connected to

- **owns:** the event/global tables
- **owned-by:** none
- **joins:** [wasocket](../connection/wasocket.md)
- **looks-like-but-is-not:** [logger](logger.md)

## If you change this

- **Hits:** `tests/test_messages.cpp` / e2e `SocketUtilities` (the `w:stats` stanza)
- **Does not hit:** anything on the message path

## Surfaces

| Surface | Role |
|---|---|
| apps | build `BinaryInfo`, call `sendWAMBuffer` |

## See

- Source: `src/wam/wam.h`, `src/wam/encode.cpp`
