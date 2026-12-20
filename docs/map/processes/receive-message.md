---
type: process
universe: live
status: verified
verified: 2026-12-20 @ 1bab8f1
description: Stanza to decrypt to processMessage to events, receipts and retries
consumes:
  - ../objects/signal/signal-repository.md
  - ../objects/binary/binary-node.md
produces:
  - ../objects/messages/wamessage.md
  - ../objects/connection/event-bus.md
---

# receive-message

A `<message>` stanza becomes a `MessagesUpsert` event, an ack and a receipt.

## Input → Movement → Output

Input: a `<message>` stanza on the worker. Movement: it is decoded (addressing, sender), each `<enc>` decrypted through the repository, acked, upserted, and `processMessage` applies protocol content (reactions, edits, history notifications, LID mappings). Output: events, a delivery receipt, or a retry receipt when decryption failed.

## Why this shape

An unacked stanza is redelivered; a failed decryption without a retry receipt loses the message for good. Processing runs inside the event buffer so a burst of offline messages reaches apps as one batch.

## Steps

1. Registered: `src/socket/messages_recv.cpp:69`; `handleMessage`: `src/socket/messages_recv.cpp:436`.
2. Decode and decrypt: `src/utils/decode_wa_message.h:53`, `src/utils/decode_wa_message.h:61`; Signal: `src/signal/repository.h:40`.
3. Ack: `src/utils/decode_wa_message.h:65`; retry on failure: `src/socket/messages_recv.cpp:148`.
4. Upsert and process: `src/socket/chats.cpp:302`, `src/utils/process_message.h:63`.
5. Receipts from others: `src/socket/messages_recv.cpp:585`.

## If you change this

- **Hits:** receive, retry and receipt e2e; every app's `MessagesUpsert` listener
- **Does not hit:** [send-message](send-message.md) (except resend on a peer's retry)

## Surfaces

| Surface | Role |
|---|---|
| apps | `MessagesUpsert`, `MessagesUpdate`, `MessageReceiptUpdate` events |

## See

- Objects: [messages-recv-socket](../objects/messages/messages-recv-socket.md), [message-processing](../objects/messages/message-processing.md), [signal-repository](../objects/signal/signal-repository.md), [event-buffer](../objects/connection/event-buffer.md), [retry-manager](../objects/messages/retry-manager.md)
- Source: `src/socket/messages_recv.cpp`
