---
type: object
cluster: connection
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: src/utils/event_buffer.h
description: Baileys' event buffer - ev.buffer/flush and consolidated EventBatch for ev.process
---

# event-buffer

`utils::EventBuffer`: port of Baileys `Utils/event-buffer.ts`. While buffering, bufferable
events are merged (chat updates into upserts, message updates/reactions/receipts into the
message) and released together on flush.

## Why this shape

A relogin floods the client with offline messages and receipts; Baileys buffers until the
offline notifications are processed so apps see one consolidated batch, not thousands of
small events. Merging needs JS object order, hence `InsertionMap`.

## Shape

- Port note and attachment as an interceptor: `src/utils/event_buffer.h:14`
- `InsertionMap`: `src/utils/event_buffer.h:20`; `BufferedEventData`: `src/utils/event_buffer.h:83`
- `EventBatch` for `eventBuffer().process()`: `src/utils/event_buffer.h:124`
- `EventBuffer`: `src/utils/event_buffer.h:140`
- The socket creates it: `src/socket/socket.cpp:81`; buffers on relogin `src/socket/socket.cpp:193`; flushes after offline notifications `src/socket/socket.cpp:706`

## Connected to

- **owns:** the buffered data
- **owned-by:** [wasocket](wasocket.md)
- **joins:** [event-bus](event-bus.md), [chats-socket](../appstate/chats-socket.md), [messages-recv-socket](../messages/messages-recv-socket.md)
- **looks-like-but-is-not:** [history-sync](../messages/history-sync.md), which emits its own `MessagingHistorySet`

## If you change this

- **Hits:** the order and shape of events apps see after relogin; `tests/test_e2e.cpp` history and receive tests; `examples/history_dump.cpp` (uses `ev.process`)
- **Does not hit:** what is persisted ([auth-state](../auth/auth-state.md))

## Surfaces

| Surface | Role |
|---|---|
| apps | `ev.buffer()`, `ev.flush()`, `eventBuffer().process()` |

## See

- Source: `src/utils/event_buffer.h`, `src/utils/event_buffer.cpp`
