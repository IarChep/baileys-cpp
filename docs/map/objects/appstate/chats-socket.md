---
type: object
cluster: appstate
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: src/socket/chats.h
description: ChatsSocket - presence, privacy, profile, app-state resync/patch, message upsert, init queries
---

# chats-socket

Port of Baileys `Socket/chats.ts` (`makeChatsSocket`): presence, privacy settings, profile,
blocklist, app-state resync and patches, chat modifications, and the upsert path that runs
`processMessage` and history sync.

## Why this shape

First layer above `WASocket`, as in Baileys: everything later layers emit as chat state goes
through `upsertMessage`. Init queries (props, blocklist, privacy) are sent together with
`sendQuery` and awaited one by one so login waits for one round trip, not three.

## Shape

- `ChatsSocket`: `src/socket/chats.h:21`; handlers `src/socket/chats.cpp:57`
- `upsertMessage`: `src/socket/chats.h:30`; processing `src/socket/chats.cpp:302`; history `src/socket/chats.cpp:336`
- Presence, privacy: `src/socket/chats.h:34`, `src/socket/chats.h:40`
- Profile, status, business profile, blocklist: `src/socket/chats.h:53`, `src/socket/chats.h:71`
- App state: `resyncAppState`, `appPatch`, `chatModify`: `src/socket/chats.h:74`, `src/socket/chats.cpp:429`, `src/socket/chats.cpp:539`
- `executeInitQueries`: `src/socket/chats.h:114`, `src/socket/chats.cpp:168`

## Connected to

- **owns:** nothing beyond its caches
- **owned-by:** [socket-layers](../connection/socket-layers.md) (directly above `WASocket`)
- **joins:** [app-state-sync](app-state-sync.md), [message-processing](../messages/message-processing.md), [history-sync](../messages/history-sync.md), [event-buffer](../connection/event-buffer.md), [usync](../social/usync.md)
- **looks-like-but-is-not:** [messages-recv-socket](../messages/messages-recv-socket.md) (decodes stanzas, then calls `upsertMessage`)

## If you change this

- **Hits:** `tests/test_e2e.cpp` app-state, presence, privacy, init-query cases; `examples/chat_tools.cpp`, `examples/presence_watch.cpp`, `examples/profile.cpp`; [sync-app-state](../../processes/sync-app-state.md)
- **Does not hit:** [messages-send-socket](../messages/messages-send-socket.md) relay

## Surfaces

| Surface | Role |
|---|---|
| apps | presence, privacy, profile, `chatModify`, `star`, `resyncAppState` |

## See

- Source: `src/socket/chats.h`, `src/socket/chats.cpp`
