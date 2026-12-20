---
type: object
cluster: core
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: proto/WAProto.proto
description: WAProto - the generated protobuf types (proto::), included only through wa_proto.h
---

# proto

WhatsApp's protobuf schema (`proto/WAProto.proto`, Baileys' `WAProto`), compiled into the
`wa_proto` object library; C++ names join nesting with `_` (`proto::Message_ImageMessage`).

## Why this shape

WAProto has enum values named `DELETE`, `ERROR` and `WIN32`, which Windows headers and
MinGW define as macros; every file includes the generated header through `src/wa_proto.h`,
which sets those macros aside.

## Shape

- Macro guard around `WAProto.pb.h`: `src/wa_proto.h:5`
- `protobuf_generate` into `wa_proto`, linked into the library: `CMakeLists.txt:94`, `CMakeLists.txt:157`
- MinGW `WIN32` note: `CMakeLists.txt:191`

## Connected to

- **owns:** every `proto::` type
- **owned-by:** none
- **joins:** [wamessage](../messages/wamessage.md), [message-generation](../messages/message-generation.md), [auth-creds](../auth/auth-creds.md), [app-state-sync](../appstate/app-state-sync.md), [login-payload](../auth/login-payload.md)
- **looks-like-but-is-not:** the call media protobufs in `src/voip/mlow/tables.proto` (codec tables, not WAProto)

## If you change this

- **Hits:** `tests/test_proto.cpp`; byte-identical message vectors in `tests/interop/messages_vectors.json`; protobufjs JSON (`src/utils/proto_json.h`)
- **Does not hit:** [binary-codec](../binary/binary-codec.md): stanzas are WABinary, not protobuf

## Surfaces

| Surface | Role |
|---|---|
| all layers | include `wa_proto.h` |

## See

- Source: `proto/WAProto.proto`, `src/wa_proto.h`
