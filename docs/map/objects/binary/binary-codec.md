---
type: object
cluster: binary
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: src/binary/binary.h
description: WABinary encode/decode - token dictionaries, nibble/hex packing, zlib frames
---

# binary-codec

`encodeBinaryNode` / `decodeBinaryNode`: the WABinary wire format, ported from Baileys
`WABinary/encode.ts` and `decode.ts`.

## Why this shape

The token dictionaries are copied verbatim from Baileys' `constants.ts` because the server
indexes them by byte value; any drift garbles every stanza. Decoding inflates zlib frames
itself because WhatsApp compresses larger post-login stanzas.

## Shape

- `encodeBinaryNode`, output starts with a 0x00 flag byte: `src/binary/binary.h:7`
- `decodeBinaryNode`, inflates when the flag has 0x02: `src/binary/binary.h:11`
- Tags and wire-order token dictionaries: `src/binary/constants.h:8`, `src/binary/constants.h:31`
- Called once each way, by the socket: `src/socket/socket.cpp:328` (send), `src/socket/socket.cpp:390` (receive)

## Connected to

- **owns:** the token tables
- **owned-by:** [wasocket](../connection/wasocket.md) (only caller)
- **joins:** [binary-node](binary-node.md), [jid](jid.md) (JID packing)
- **looks-like-but-is-not:** [noise-handler](../connection/noise-handler.md) (encrypts the encoded frame)

## If you change this

- **Hits:** `tests/test_binary.cpp`, `tests/test_jid.cpp`; every connection (the fake server uses the same codec, so e2e will not catch a symmetric bug - the vectors do)
- **Does not hit:** [proto](../core/proto.md). Note: there is no fuzz target for `decodeBinaryNode` (`tests/fuzz/` covers VoIP only)

## Surfaces

| Surface | Role |
|---|---|
| `WASocket` | sole caller |

## See

- Source: `src/binary/binary.h`, `src/binary/encode.cpp`, `src/binary/decode.cpp`
