---
type: process
universe: live
status: verified
verified: 2026-12-20 @ 1bab8f1
description: History sync notification to downloaded, inflated, emitted history
consumes:
  - ../objects/messages/history-sync.md
  - ../objects/messages/media.md
produces:
  - ../objects/connection/event-bus.md
  - ../objects/signal/lid-mapping.md
---

# sync-history

The phone's history arrives as notifications that become `MessagingHistorySet` events.

## Input → Movement → Output

Input: a protocol message `HISTORY_SYNC_NOTIFICATION` from our own phone. Movement: `processMessage` hands it to the chats layer, which (if `shouldSyncHistoryMessage` agrees) downloads the blob or uses the inline payload, inflates and decodes it, stores LID mappings. Output: one `MessagingHistorySet` per chunk.

## Why this shape

Only notifications from our own account are accepted (anyone else could inject history); chunks are independent, so one bad download does not stop the rest.

## Steps

1. Self-only protocol message: `src/utils/process_message.cpp:158`, `src/utils/process_message.cpp:168`.
2. Download and process: `src/socket/chats.cpp:336`, `src/utils/history.h:32`.
3. Emit: `src/socket/chats.cpp:376`.

## If you change this

- **Hits:** history e2e; `examples/history_dump.cpp`
- **Does not hit:** [sync-app-state](sync-app-state.md)

## Surfaces

| Surface | Role |
|---|---|
| apps | `MessagingHistorySet`, `Config::shouldSyncHistoryMessage`, `fetchMessageHistory` |

## See

- Objects: [history-sync](../objects/messages/history-sync.md), [chats-socket](../objects/appstate/chats-socket.md), [media](../objects/messages/media.md)
- Source: `src/socket/chats.cpp`, `src/utils/history.cpp`
