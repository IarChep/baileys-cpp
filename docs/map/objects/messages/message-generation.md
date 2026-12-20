---
type: object
cluster: messages
universe: live
status: verified
verified: 2026-12-20 @ 1bab8f1
entity: src/utils/messages.h
description: AnyMessageContent -> proto::Message -> WAMessage (Baileys generateWAMessage and friends)
---

# message-generation

Port of the content half of Baileys `Utils/messages.ts`: turns `AnyMessageContent` (text,
media, poll, event, contact, reaction, edit, delete, ...) into a `proto::Message` and the
`WAMessage` around it, uploading media on the way.

## Why this shape

Same pipeline as Baileys (`generateWAMessageContent` -> `generateWAMessageFromContent`) so
a Baileys content object maps field for field; uploads and link previews are injected as
callbacks in `MessageGenerationOptions`, which keeps this file free of socket state.

## Shape

- Content structs (`UrlInfo`, `PollContent`, `EventContent`, `ProductContent`, ...): `src/utils/messages.h:28`
- `AnyMessageContent`: `src/utils/messages.h:140`
- `MessageGenerationOptions` (upload, getUrlInfo, addressCache, ipFamily, ...): `src/utils/messages.h:180`
- `prepareWAMessageMedia`, `generateWAMessageContent`, `generateWAMessageFromContent`, `generateWAMessage`: `src/utils/messages.h:214`, `src/utils/messages.h:221`, `src/utils/messages.h:223`, `src/utils/messages.h:225`
- The socket fills the callbacks (link previews on): `src/socket/messages_send.cpp:704`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [media](media.md) (encrypt + upload), [media-helpers](media-helpers.md) (thumbnails, previews, waveform), [messages-send-socket](messages-send-socket.md), [wamessage](wamessage.md)
- **looks-like-but-is-not:** [messages-send-socket](messages-send-socket.md) relay: encryption and fan-out happen there, not here

## If you change this

- **Hits:** `tests/test_messages.cpp` (Baileys vectors from `tests/interop/gen_messages.mjs`); every `sendMessage` content type; README message examples
- **Does not hit:** [signal-repository](../signal/signal-repository.md)

## Surfaces

| Surface | Role |
|---|---|
| apps | `sendMessage(jid, content)`, or generate then `relayMessage` |

## See

- Source: `src/utils/messages.h`, `src/utils/messages.cpp`
