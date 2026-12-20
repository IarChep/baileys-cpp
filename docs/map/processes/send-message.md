---
type: process
universe: live
status: verified
verified: 2026-12-20 @ 1bab8f1
description: Content to proto, devices and sessions, encrypt per device, relay, ack
consumes:
  - ../objects/messages/message-generation.md
  - ../objects/signal/signal-repository.md
  - ../objects/social/usync.md
produces:
  - ../objects/messages/wamessage.md
---

# send-message

`sendMessage(jid, content)` becomes one `<message>` stanza with a ciphertext per device.

## Input → Movement → Output

Input: a JID and `AnyMessageContent`. Movement: content becomes a `proto::Message` (media uploaded, link preview fetched), recipients' and our own devices are listed through USync, missing Signal sessions are fetched, the message is encrypted per device (or once with a sender key for groups) and relayed. Output: the stanza on the wire, the `WAMessage` returned and upserted locally, the server's ack.

## Why this shape

Every device must get its own copy, including our other devices (as a `deviceSentMessage`), or they fall out of sync; sessions are addressed by LID when a mapping exists. Skipping `assertSessions` makes the first message to a new device undeliverable.

## Steps

1. `sendMessage`: `src/socket/messages_send.cpp:679`; content: `generateWAMessage` `src/utils/messages.h:225` (link previews `src/socket/messages_send.cpp:704`).
2. `relayMessage`: `src/socket/messages_send.cpp:309`.
3. Devices: `getUSyncDevices` `src/socket/messages_send.h:75`; sessions: `assertSessions` `src/socket/messages_send.h:79`.
4. Per-device `<enc>`: `createParticipantNodes` `src/socket/messages_send.cpp:276`; groups: `encryptGroupMessage` `src/signal/repository.h:51`.
5. Privacy token on 1:1: `src/socket/messages_send.cpp:597`.
6. Kept for retries: `src/socket/messages_send.h:137`.

## If you change this

- **Hits:** send e2e (1:1, group, self devices, newsletter); `examples/send_message.cpp`, `examples/echo_bot.cpp`
- **Does not hit:** [receive-message](receive-message.md), except retry receipts

## Surfaces

| Surface | Role |
|---|---|
| apps | `sendMessage`, `relayMessage` |

## See

- Objects: [messages-send-socket](../objects/messages/messages-send-socket.md), [message-generation](../objects/messages/message-generation.md), [signal-repository](../objects/signal/signal-repository.md), [sender-keys](../objects/signal/sender-keys.md), [usync](../objects/social/usync.md), [privacy-tokens](../objects/messages/privacy-tokens.md)
- Source: `src/socket/messages_send.cpp`
