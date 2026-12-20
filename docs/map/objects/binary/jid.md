---
type: object
cluster: binary
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/binary/jid.h
description: JIDs - users, LIDs, groups, newsletters, devices; encode, decode and predicates
---

# jid

WhatsApp addresses as strings (`user[:device]@server`), with Baileys' `jid-utils.ts`
helpers; `FullJid` is the decoded form.

## Why this shape

JIDs stay plain strings everywhere (as in Baileys) so stored data and events need no
conversion; `FullJid::hasDevice` exists because the encoder picks AD_JID vs JID_PAIR on the
presence of a device, not its value (`123:0@` differs from `123@`).

## Shape

- Domain bytes `WAJIDDomains` (whatsapp, lid, hosted, hosted.lid): `src/binary/jid.h:7`
- `FullJid` and `hasDevice`: `src/binary/jid.h:15`
- `jidEncode` / `jidDecode`: `src/binary/jid.h:28`
- Predicates (`isPnUser`, `isLidUser`, `isJidGroup`, `isJidNewsletter`, ...): `src/binary/jid.h:34`
- `jidNormalizedUser`, `transferDevice`: `src/binary/jid.h:45`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [lid-mapping](../signal/lid-mapping.md) (PN vs LID), [signal-repository](../signal/signal-repository.md) (addresses), [usync](../social/usync.md)
- **looks-like-but-is-not:** Signal `ProtocolAddress` (`src/signal/protocol_address.h`): name + device id derived from a JID

## If you change this

- **Hits:** `tests/test_jid.cpp`; Signal address names (vectors in `tests/test_repository.cpp`); group/newsletter routing in [messages-send-socket](../messages/messages-send-socket.md)
- **Does not hit:** [binary-node](binary-node.md) structure

## Surfaces

| Surface | Role |
|---|---|
| every layer, apps | build and compare JIDs |

## See

- Source: `src/binary/jid.h`
