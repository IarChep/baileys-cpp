---
type: process
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
description: Fetch and apply app-state patches; send chat modifications
consumes:
  - ../objects/appstate/app-state-sync.md
  - ../objects/auth/key-store.md
produces:
  - ../objects/connection/event-bus.md
---

# sync-app-state

Collections of encrypted mutations are pulled, verified and applied, or pushed as a patch.

## Input → Movement → Output

Input: a `dirty`/`server_sync` signal, initial sync after pairing, or a `chatModify` call. Movement: `resyncAppState` fetches snapshots and patches per collection, decodes them with app-state keys, checks LTHash/MACs and applies each sync action; `appPatch` encodes a mutation and sends it. Output: chat/contact/label events and stored collection versions.

## Why this shape

All devices must agree, so versions and LTHashes are stored and verified; a missing key parks the collection until the phone shares it rather than corrupting state.

## Steps

1. Triggers: `src/socket/chats.cpp:82`, `src/socket/chats.cpp:318`, `src/socket/messages_recv.cpp:772`.
2. `resyncAppState`: `src/socket/chats.cpp:429`; decode: `src/socket/chats.cpp:485`, `src/socket/chats.cpp:492`.
3. Apply: `processSyncAction` `src/socket/chats.cpp:422`.
4. Outgoing: `appPatch` `src/socket/chats.cpp:539`, `encodeSyncdPatch` `src/utils/chat_utils.h:100`.

## If you change this

- **Hits:** `tests/test_appstate.cpp`; app-state e2e; `examples/chat_tools.cpp`
- **Does not hit:** messages

## Surfaces

| Surface | Role |
|---|---|
| apps | `chatModify`, `star`, `addOrEditContact`, `resyncAppState`; chat/contact events |

## See

- Objects: [app-state-sync](../objects/appstate/app-state-sync.md), [chats-socket](../objects/appstate/chats-socket.md), [key-store](../objects/auth/key-store.md)
- Source: `src/socket/chats.cpp`
