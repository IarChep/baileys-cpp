---
type: object
cluster: binary
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/binary/node.h
description: BinaryNode - the stanza tree every layer above Noise speaks
---

# binary-node

`binary::BinaryNode` is a WhatsApp stanza (Baileys' `BinaryNode` of `WABinary`): a tag,
string attributes, and content that is nothing, text, bytes or child nodes.

## Why this shape

It mirrors the JS object one-to-one so ported handler code reads like Baileys; `attrs` is a
sorted `std::map`, which the encoder relies on only for determinism, not for wire meaning.

## Shape

- `tag`, `attrs`, `content` (`std::variant<monostate, string, Bytes, vector<BinaryNode>>`): `src/binary/node.h:15`, `src/binary/node.h:17`
- Child lookup `getChild` / `getChildren`: `src/binary/node.h:23`, `src/binary/node.h:32`
- Helpers (Baileys `generic-utils.ts`): `attr`, `attrOr`, `getChildBuffer`, `reduceToDictionary`: `src/binary/node_utils.h:10`
- `assertNodeErrorFree` turns `<error code text/>` into `WaError`: `src/binary/node_utils.h:32`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [binary-codec](binary-codec.md) (wire form), [wasocket](../connection/wasocket.md) (`sendNode`, `query`), every socket layer
- **looks-like-but-is-not:** `proto::` messages ([proto](../core/proto.md)): message bodies are protobuf, carried as bytes inside nodes

## If you change this

- **Hits:** every stanza builder and handler in `src/socket/` and `src/voip/stanza.cpp`; the fake server in `tests/fake_wa_server.h`
- **Does not hit:** [noise-handler](../connection/noise-handler.md): it frames bytes, not nodes

## Surfaces

| Surface | Role |
|---|---|
| socket layers, call engine | build and read |
| apps | `query()`, `sendNode()`, raw handlers |

## See

- Source: `src/binary/node.h`, `src/binary/node_utils.h`
