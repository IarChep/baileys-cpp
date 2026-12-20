---
type: object
cluster: messages
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: src/types/message.h
description: WAMessage and WAMessageKey - the message record every event and store uses
---

# wamessage

`WAMessage` / `WAMessageKey` are Baileys' `Types/Message.ts`: a key (chat, id, fromMe,
participant, LID/PN alternates) plus `proto::WebMessageInfo` fields.

## Why this shape

Optional strings use `""` for Baileys' `undefined` because every Baileys consumer tests
`key.participant || ...`; ported code keeps its checks. Persisted protobufs use
protobufjs' JSON so stores interoperate with Baileys.

## Shape

- `WAMessageKey` and proto conversion: `src/types/message.h:14`, `src/types/message.h:28`
- `WAMessage` (`info` without its key): `src/types/message.h:32`
- `WAMessageUpdate`, `MessageUserReceiptUpdate`: `src/types/message.h:54`, `src/types/message.h:61`
- protobufjs JSON for stored protos: `src/utils/proto_json.h:7`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [proto](../core/proto.md), [event-bus](../connection/event-bus.md) (`MessagesUpsert`, `MessagesUpdate`), [message-generation](message-generation.md), [message-processing](message-processing.md)
- **looks-like-but-is-not:** `proto::WebMessageInfo`: the wire/history form, which `WAMessage::toProto()` produces

## If you change this

- **Hits:** every event listener in apps and examples; `tests/test_messages.cpp`; history and receive e2e
- **Does not hit:** [binary-node](../binary/binary-node.md)

## Surfaces

| Surface | Role |
|---|---|
| apps | read from events, pass to `sendMessage` options (quoted, edit, delete) |

## See

- Source: `src/types/message.h`
