---
type: object
cluster: messages
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: src/utils/message_retry_manager.h
description: MessageRetryManager - recent sent messages for resend, session recreation, phone requests
---

# retry-manager

`utils::MessageRetryManager`: port of Baileys `Utils/message-retry-manager.ts`. Keeps recently
sent messages so a peer's retry receipt can be answered with a resend, decides when to
recreate a session, and schedules placeholder requests to the phone.

## Why this shape

A recipient device that failed to decrypt sends a retry receipt; without the plaintext we
cannot resend, so recent messages are cached (`Config::enableRecentMessageCache`). Session
recreation is rate-limited (once an hour per JID) to avoid loops.

## Shape

- `RetryStatistics`, `Scheduler` (runs on the worker): `src/utils/message_retry_manager.h:34`, `src/utils/message_retry_manager.h:39`
- `MessageRetryManager`: `src/utils/message_retry_manager.h:45`
- Owned by `MessagesSendSocket`: `src/socket/messages_send.h:137`; switch: `src/config.h:112`

## Connected to

- **owns:** recent messages, retry counters
- **owned-by:** [messages-send-socket](messages-send-socket.md)
- **joins:** [messages-recv-socket](messages-recv-socket.md) (retry receipts)
- **looks-like-but-is-not:** `msgRetryCounterCache` on the receive side (our own retry requests)

## If you change this

- **Hits:** retry e2e cases; memory use under heavy sending
- **Does not hit:** [signal-session](../signal/signal-session.md) internals

## Surfaces

| Surface | Role |
|---|---|
| apps | `messageRetryManager()` statistics |

## See

- Source: `src/utils/message_retry_manager.h`
