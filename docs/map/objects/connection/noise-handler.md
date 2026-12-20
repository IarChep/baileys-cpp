---
type: object
cluster: connection
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: src/noise/noise_handler.h
description: Noise XX handshake (25519, AES-GCM, SHA-256) and transport framing over the WebSocket
---

# noise-handler

`noise::NoiseHandler`: port of Baileys `Utils/noise-handler.ts`,
`Noise_XX_25519_AESGCM_SHA256` with WhatsApp's intro header and 3-byte length framing.

## Why this shape

WhatsApp authenticates its server by a certificate chain inside the Noise handshake, pinned
to `WA_CERT_DETAILS.PUBLIC_KEY`; the pin is injectable only so the fake server in tests can
sign its own chain. Frames may split across WebSocket messages, so decoding buffers.

## Shape

- Handshake (running hash, one counter) vs transport (per-direction counters): `src/noise/noise_handler.h:11`
- Constructor: ephemeral key, header, routing info, cert root pin: `src/noise/noise_handler.h:14`
- Pinned intermediate check: `src/noise/noise_handler.cpp:130`
- `encodeFrame` / `decodeFrame` (reassembly): `src/noise/noise_handler.h:26`, `src/noise/noise_handler.h:29`
- Driven under `noiseMtx_` by the socket: `src/socket/socket.h:294`, `src/socket/socket.cpp:354`

## Connected to

- **owns:** the session keys and counters
- **owned-by:** [wasocket](wasocket.md)
- **joins:** [crypto](../core/crypto.md), [config](config.md) (`noiseCertRootKey`, test-only)
- **looks-like-but-is-not:** [tls-stream](../net/tls-stream.md): the outer TLS; Noise runs inside it

## If you change this

- **Hits:** `tests/test_noise.cpp`; every e2e login (`tests/fake_wa_server.h` plays the server side); `WrongCertRootIsFatal` in `tests/test_e2e.cpp`
- **Does not hit:** [binary-codec](../binary/binary-codec.md)

## Surfaces

| Surface | Role |
|---|---|
| `WASocket` | sole user |

## See

- Source: `src/noise/noise_handler.h`, `src/noise/noise_handler.cpp`
