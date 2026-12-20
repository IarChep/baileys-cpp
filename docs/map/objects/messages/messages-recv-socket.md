---
type: object
cluster: messages
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: src/socket/messages_recv.h
description: MessagesRecvSocket - incoming message/receipt/notification/call/ack stanzas, retries, acks
---

# messages-recv-socket

Port of Baileys `Socket/messages-recv.ts`: handles `message`, `receipt`, `notification`,
`call` and `ack` stanzas, decrypts, acks, asks for retries and placeholder resends.

## Why this shape

Every stanza must be acked or the server redelivers it; a message that fails to decrypt is
answered with a retry receipt carrying fresh keys rather than dropped. Handlers run on the
worker inside the event buffer (`processNode`), as Baileys' `processNodeWithBuffer`.

## Shape

- Registrations: `src/socket/messages_recv.cpp:69`
- `handleMessage`: `src/socket/messages_recv.h:49`, `src/socket/messages_recv.cpp:436`
- `handleReceipt`: `src/socket/messages_recv.cpp:585`; `handleNotification`, `handleCall`, `handleBadAck`: `src/socket/messages_recv.h:51`
- `sendMessageAck`, `rejectCall`: `src/socket/messages_recv.h:25`
- `sendRetryRequest`: `src/socket/messages_recv.cpp:148`; `msgRetryCounterCache`: `src/socket/messages_recv.h:73`
- `fetchMessageHistory`, `requestPlaceholderResend`: `src/socket/messages_recv.h:34`, `src/socket/messages_recv.h:37`

## Connected to

- **owns:** the retry counter cache
- **owned-by:** [socket-layers](../connection/socket-layers.md) (above `MessagesSendSocket`)
- **joins:** [message-processing](message-processing.md), [signal-repository](../signal/signal-repository.md), [retry-manager](retry-manager.md), [event-buffer](../connection/event-buffer.md), [calls-socket](../voip/calls-socket.md) (call offers)
- **looks-like-but-is-not:** [chats-socket](../appstate/chats-socket.md) `processMessage`: protocol messages are applied there after decoding

## If you change this

- **Hits:** `tests/test_e2e.cpp` receive, retry, receipt, notification cases; [receive-message](../../processes/receive-message.md)
- **Does not hit:** [message-generation](message-generation.md)

## Surfaces

| Surface | Role |
|---|---|
| apps | events; `fetchMessageHistory`, `requestPlaceholderResend`, `rejectCall` |

## See

- Source: `src/socket/messages_recv.h`, `src/socket/messages_recv.cpp`
