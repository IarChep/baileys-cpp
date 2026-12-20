---
type: object
cluster: social
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: src/socket/business.h
description: BusinessSocket - catalog, collections, orders, products, business profile
---

# business-socket

Port of Baileys `Socket/business.ts` (`makeBusinessSocket`): WhatsApp Business catalog,
products, orders and profile.

## Why this shape

Stanza wrappers with Baileys' names, including its misspelled `updateBussinesProfile` kept as
an alias so ported code compiles; product images are uploaded like media first.

## Shape

- `BusinessSocket`: `src/socket/business.h:11`
- Catalog, collections, orders: `src/socket/business.h:21`
- Products: `src/socket/business.h:27`
- Profile and cover photo (with the Baileys alias): `src/socket/business.h:33`, `src/socket/business.h:35`, `src/socket/business.h:39`

## Connected to

- **owns:** nothing
- **owned-by:** [socket-layers](../connection/socket-layers.md) (above `MessagesRecvSocket`)
- **joins:** [media](../messages/media.md), `src/utils/business.h` parsers
- **looks-like-but-is-not:** `getBusinessProfile` on [chats-socket](../appstate/chats-socket.md) (reads anyone's profile)

## If you change this

- **Hits:** business e2e; `examples/business_catalog.cpp`
- **Does not hit:** messaging

## Surfaces

| Surface | Role |
|---|---|
| apps | catalog and product methods |

## See

- Source: `src/socket/business.h`
