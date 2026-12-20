---
type: object
cluster: social
universe: live
status: verified
verified: 2026-12-20 @ 1bab8f1
entity: src/socket/newsletter.h
description: NewsletterSocket - WhatsApp channels over GraphQL (w:mex)
---

# newsletter-socket

Port of Baileys `Socket/newsletter.ts` (`makeNewsletterSocket`): channels, through GraphQL
queries (`w:mex`) whose ids and response paths come from `Types/Mex.ts`.

## Why this shape

Where Baileys returns untyped GraphQL results, the C++ API returns the JSON text instead of
inventing types that would drift; typed results only where Baileys has them
(`NewsletterMetadata`).

## Shape

- `NewsletterSocket`: `src/socket/newsletter.h:11`
- Create, update, metadata, follow, mute, picture: `src/socket/newsletter.h:20`
- Query ids: `src/socket/mex.h:4`; types `src/types/newsletter.h:9`, `src/types/newsletter.h:30`

## Connected to

- **owns:** nothing
- **owned-by:** [socket-layers](../connection/socket-layers.md) (above `GroupsSocket`)
- **joins:** [media](../messages/media.md) (pictures), [messages-send-socket](../messages/messages-send-socket.md) (plaintext sends to `@newsletter`)
- **looks-like-but-is-not:** [groups-socket](groups-socket.md)

## If you change this

- **Hits:** newsletter e2e; `examples/channels.cpp`
- **Does not hit:** [signal-repository](../signal/signal-repository.md)

## Surfaces

| Surface | Role |
|---|---|
| apps | `newsletter*` methods |

## See

- Source: `src/socket/newsletter.h`, `src/socket/mex.h`
