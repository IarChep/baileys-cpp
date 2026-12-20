---
type: object
cluster: social
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: src/socket/usync.h
description: USync queries - devices, contacts, LIDs, status, disappearing mode; onWhatsApp
---

# usync

Port of Baileys `WAUSync`: one `<usync>` query asks about many users with chosen protocols
(devices, contact, lid, status, disappearing mode, ...).

## Why this shape

Builder API as in Baileys (`USyncQuery().withDeviceProtocol().withUser(...)`) so ported call
sites read the same; the socket owns execution (`executeUSyncQuery`), this file only builds
and parses.

## Shape

- `USyncUser` builder: `src/socket/usync.h:12`
- Result types: `src/socket/usync.h:46`, `src/socket/usync.h:90`
- `USyncQuery`, `toNode`, `parseResult`: `src/socket/usync.h:95`, `src/socket/usync.h:123`, `src/socket/usync.h:125`
- Execution and `onWhatsApp` on the socket: `src/socket/socket.h:199`, `src/socket/socket.h:206`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [wasocket](../connection/wasocket.md), [messages-send-socket](../messages/messages-send-socket.md) (device lists), [lid-mapping](../signal/lid-mapping.md) (PN from LID)
- **looks-like-but-is-not:** GraphQL `w:mex` ([newsletter-socket](newsletter-socket.md))

## If you change this

- **Hits:** device fan-out on every send; `onWhatsApp` e2e
- **Does not hit:** [binary-codec](../binary/binary-codec.md)

## Surfaces

| Surface | Role |
|---|---|
| apps | `onWhatsApp`, `executeUSyncQuery` |

## See

- Source: `src/socket/usync.h`
