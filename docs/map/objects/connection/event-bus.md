---
type: object
cluster: connection
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: src/events.h
description: sock.ev - typed EventEmitter, listeners on the worker; event structs in types/events.h
---

# event-bus

`EventEmitter`, the C++ `sock.ev`: `on<E>`, `off`, `emit`, with one struct per Baileys
event name (`ConnectionUpdate`, `MessagesUpsert`, `CredsUpdate`, ...).

## Why this shape

Listeners run synchronously on the worker thread, in registration order, so they may block on
socket methods exactly like Baileys listeners `await`; `off()` waits until the listener has
stopped, so it can capture locals by reference. Buffering is delegated to an interceptor
([event-buffer](event-buffer.md)) instead of living in the emitter.

## Shape

- Contract and usage: `src/events.h:15`; `EventEmitter`: `src/events.h:28`
- `off` semantics: `src/events.h:22`, `src/events.h:41`
- `buffer` / `flush` delegate to the interceptor: `src/events.h:78`, `src/events.h:81`
- `emit`: `src/events.h:91`
- Event structs: `src/types/events.h:23` (`MessagesUpsert` onwards)
- Owned by the socket as `ev`: `src/socket/socket.h:100`

## Connected to

- **owns:** listeners
- **owned-by:** [wasocket](wasocket.md)
- **joins:** [event-buffer](event-buffer.md), every layer that emits
- **looks-like-but-is-not:** call events on [calls-socket](../voip/calls-socket.md), emitted by the call engine on its own schedule thread

## If you change this

- **Hits:** every `ev.on` in examples and tests; the threading promise in `src/socket/socket.h:81`
- **Does not hit:** [binary-node](../binary/binary-node.md) handlers (`onNode`)

## Surfaces

| Surface | Role |
|---|---|
| apps, examples | listen |
| layers | emit |

## See

- Source: `src/events.h`, `src/types/events.h`
