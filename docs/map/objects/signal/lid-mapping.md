---
type: object
cluster: signal
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/signal/lid_mapping.h
description: Phone-number <-> LID user mappings, cached, resolved through USync when unknown
---

# lid-mapping

`signal::LIDMappingStore`: port of Baileys `Signal/lid-mapping.ts`. WhatsApp addresses users
by LID (a privacy id) as well as by phone number; this store maps one to the other.

## Why this shape

Sessions are kept under the LID address, so every send to a PN JID needs its LID; mappings
come from stanzas, history sync and, when unknown, a USync query supplied by the socket. Both
directions are stored (`<pn>` and `<lid>_reverse`) to answer either lookup in one read.

## Shape

- Storage layout: `src/signal/lid_mapping.h:11`; `LIDMapping`: `src/signal/lid_mapping.h:16`
- `LIDMappingStore`, USync fallback: `src/signal/lid_mapping.h:22`, `src/signal/lid_mapping.h:24`
- `storeLIDPNMappings`, `getLIDForPN`, `getLIDsForPNs`, `getPNForLID`: `src/signal/lid_mapping.h:30`

## Connected to

- **owns:** nothing (stored in the key store)
- **owned-by:** [signal-repository](signal-repository.md)
- **joins:** [key-store](../auth/key-store.md) (`lid-mapping`), [usync](../social/usync.md), [jid](../binary/jid.md), [history-sync](../messages/history-sync.md)
- **looks-like-but-is-not:** device lists (`device-list` key, [messages-send-socket](../messages/messages-send-socket.md))

## If you change this

- **Hits:** `tests/test_repository.cpp`; session migration; [send-message](../../processes/send-message.md) (address choice)
- **Does not hit:** [auth-creds](../auth/auth-creds.md) beyond `me.lid`

## Surfaces

| Surface | Role |
|---|---|
| apps | `signalRepository().lidMapping()` |

## See

- Source: `src/signal/lid_mapping.h`
