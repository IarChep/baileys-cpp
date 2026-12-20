---
type: object
cluster: messages
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/utils/decode_wa_message.h
description: Decoding message stanzas (decode-wa-message) and applying them (process-message)
---

# message-processing

Two Baileys ports in sequence: `decode-wa-message.ts` turns a `<message>` stanza into a
`WAMessage` (addressing, decryption per `<enc>`), and `process-message.ts` applies what it
means (protocol messages, reactions, poll votes, history notifications, LID mappings).

## Why this shape

Decoding is pure stanza + repository work, so it is a function the receive layer calls;
processing needs chat state and emits events, so it takes a `ProcessMessageContext` filled by
the socket. Both mirror Baileys line by line, including the NACK codes.

## Shape

- NACK and server error codes: `src/utils/decode_wa_message.h:15`, `src/utils/decode_wa_message.h:33`
- `extractAddressingContext`, `decodeMessageNode`, `decryptMessageNode`: `src/utils/decode_wa_message.h:44`, `src/utils/decode_wa_message.h:53`, `src/utils/decode_wa_message.h:61`
- `buildAckStanza`: `src/utils/decode_wa_message.h:65`
- `cleanMessage`, `ProcessMessageContext`, `processMessage`: `src/utils/process_message.h:22`, `src/utils/process_message.h:45`, `src/utils/process_message.h:63`
- Called from `ChatsSocket`: `src/socket/chats.cpp:302`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [messages-recv-socket](messages-recv-socket.md), [chats-socket](../appstate/chats-socket.md), [signal-repository](../signal/signal-repository.md), [history-sync](history-sync.md)
- **looks-like-but-is-not:** [event-buffer](../connection/event-buffer.md) (merges what processing emits)

## If you change this

- **Hits:** `tests/test_messages.cpp`, receive e2e; what events apps get for each protocol message
- **Does not hit:** [messages-send-socket](messages-send-socket.md)

## Surfaces

| Surface | Role |
|---|---|
| receive layer | callers |

## See

- Source: `src/utils/decode_wa_message.h`, `src/utils/process_message.h`
