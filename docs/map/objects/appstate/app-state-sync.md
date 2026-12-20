---
type: object
cluster: appstate
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/utils/chat_utils.h
description: App-state sync (Syncd) - LTHash, patch MACs, encode/decode patches and snapshots, sync actions
---

# app-state-sync

Port of Baileys `Utils/chat-utils.ts` and `lt-hash.ts`: WhatsApp's app state (archive, pin,
mute, star, contacts, labels, ...) is a set of collections of encrypted mutations whose
integrity is an LTHash, synced as snapshots plus patches.

## Why this shape

Every linked device must reach the same state, so each mutation carries MACs and the
collection's LTHash is checked after applying patches; a key we do not have yet makes the
collection wait for `APP_STATE_SYNC_KEY_SHARE` instead of failing. Mutations keep insertion
order (JS object semantics) because Baileys emits them in that order.

## Shape

- Collections (`WAPatchName`): `src/utils/chat_utils.h:23`
- LTHash and state: `src/utils/chat_utils.h:27`, `src/utils/chat_utils.h:34`
- Keys and MACs: `mutationKeys` .. `generatePatchMac`: `src/utils/chat_utils.h:46`
- `MissingAppStateKeyError`: `src/utils/chat_utils.h:63`
- `encodeSyncdPatch`, `decodeSyncdPatch`, `decodeSyncdSnapshot`, `decodePatches`, `extractSyncdPatches`: `src/utils/chat_utils.h:100`, `src/utils/chat_utils.h:111`, `src/utils/chat_utils.h:119`, `src/utils/chat_utils.h:124`, `src/utils/chat_utils.h:136`
- `ChatModification` -> patch, `processSyncAction`: `src/utils/chat_utils.h:144`, `src/utils/chat_utils.h:185`, `src/utils/chat_utils.h:196`
- MAC verification switch: `src/config.h:123`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [chats-socket](chats-socket.md), [key-store](../auth/key-store.md) (`app-state-sync-key`, `app-state-sync-version`), [crypto](../core/crypto.md)
- **looks-like-but-is-not:** [history-sync](../messages/history-sync.md)

## If you change this

- **Hits:** `tests/test_appstate.cpp` (Baileys vectors from `tests/interop/gen_appstate.mjs`); app-state e2e; every device of the account (a bad MAC desyncs them)
- **Does not hit:** message encryption

## Surfaces

| Surface | Role |
|---|---|
| `ChatsSocket` | sole caller |

## See

- Source: `src/utils/chat_utils.h`, `src/utils/chat_utils.cpp`
