---
type: object
cluster: messages
universe: live
status: verified
verified: 2026-12-20 @ 1bab8f1
entity: src/utils/history.h
description: History sync blobs - download, inflate, decode, into chats/contacts/messages/LID mappings
---

# history-sync

Port of Baileys `Utils/history.ts`: the phone sends history as `HistorySyncNotification`s;
each points to an encrypted zlib blob (or carries it inline) that becomes chats, contacts,
messages and LID-PN mappings.

## Why this shape

History is large and arrives in chunks after pairing, so each notification is downloaded,
inflated and decoded independently and emitted as one `MessagingHistorySet`; the rvalue
overload moves messages out instead of copying.

## Shape

- `HistoryData`: `src/utils/history.h:12`
- `processHistoryMessage`: `src/utils/history.h:23`; `inflateZlib`: `src/utils/history.h:27`
- `downloadHistory`, `downloadAndProcessHistorySyncNotification`: `src/utils/history.h:29`, `src/utils/history.h:32`
- Called from `ChatsSocket`: `src/socket/chats.cpp:336`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [media](media.md) (download), [chats-socket](../appstate/chats-socket.md), [lid-mapping](../signal/lid-mapping.md), [auth-creds](../auth/auth-creds.md) (`processedHistoryMessages`)
- **looks-like-but-is-not:** [app-state-sync](../appstate/app-state-sync.md) (settings, not messages)

## If you change this

- **Hits:** history e2e; `examples/history_dump.cpp`; [sync-history](../../processes/sync-history.md)
- **Does not hit:** [messages-send-socket](messages-send-socket.md)

## Surfaces

| Surface | Role |
|---|---|
| apps | `MessagingHistorySet` event, `Config::shouldSyncHistoryMessage` |

## See

- Source: `src/utils/history.h`
