---
type: object
cluster: messages
universe: live
status: verified
verified: 2026-12-20 @ 1bab8f1
entity: src/socket/messages_send.h
description: MessagesSendSocket - sendMessage, relay, device fan-out, sessions, receipts, media upload
---

# messages-send-socket

Port of Baileys `Socket/messages-send.ts`: `sendMessage` and `relayMessage`, resolving
recipients' devices, asserting Signal sessions, encrypting per device (or once per group with
sender keys), receipts and media upload.

## Why this shape

WhatsApp is multi-device: one message is encrypted for every device of every recipient and of
our own account; device lists come from USync (cached), missing sessions from `encrypt/get`
bundles. Order and stanza shape follow Baileys because the server rejects deviations silently.

## Shape

- `sendMessage`: `src/socket/messages_send.h:59`, `src/socket/messages_send.cpp:679`
- `relayMessage`: `src/socket/messages_send.h:64`, `src/socket/messages_send.cpp:309`
- Receipts, `readMessages`: `src/socket/messages_send.h:67`, `src/socket/messages_send.h:72`
- `getUSyncDevices`, `assertSessions`: `src/socket/messages_send.h:75`, `src/socket/messages_send.h:79`
- Per-device `<enc>` nodes: `createParticipantNodes` `src/socket/messages_send.cpp:276`
- Privacy token on 1:1: `src/socket/messages_send.cpp:597`
- Media: `refreshMediaConn`, `waUploadToServer`, `updateMediaMessage`: `src/socket/messages_send.h:101`, `src/socket/messages_send.cpp:793`
- Owns the retry manager: `src/socket/messages_send.h:137`

## Connected to

- **owns:** [retry-manager](retry-manager.md)
- **owned-by:** [socket-layers](../connection/socket-layers.md) (above `NewsletterSocket`)
- **joins:** [signal-repository](../signal/signal-repository.md), [usync](../social/usync.md), [message-generation](message-generation.md), [media](media.md), [privacy-tokens](privacy-tokens.md), [lid-mapping](../signal/lid-mapping.md)
- **looks-like-but-is-not:** newsletter sends ([newsletter-socket](../social/newsletter-socket.md)): plaintext, no fan-out

## If you change this

- **Hits:** `tests/test_e2e.cpp` send cases (1:1, group, self devices, media); [send-message](../../processes/send-message.md); every example that sends
- **Does not hit:** [messages-recv-socket](messages-recv-socket.md) handlers (except retry resend)

## Surfaces

| Surface | Role |
|---|---|
| apps | `sendMessage`, `relayMessage`, `readMessages`, `sendReceipt`, `updateMediaMessage` |

## See

- Source: `src/socket/messages_send.h`, `src/socket/messages_send.cpp`
