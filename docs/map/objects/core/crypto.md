---
type: object
cluster: core
universe: live
status: verified
verified: 2026-12-20 @ 1bab8f1
entity: src/crypto/cipher.h
description: Crypto primitives - SHA, HMAC, HKDF, AES-GCM/CBC/CTR (mbedTLS) and X25519/XEdDSA
---

# crypto

The library's only door to cryptography: symmetric primitives over mbedTLS (`cipher.h`) and
Curve25519 as Signal uses it (`curve.h`).

## Why this shape

Every byte has to match Baileys and libsignal-node exactly (AES-GCM tag appended, PKCS#7 like
Node, XEdDSA deterministic like curve25519-js), so the primitives are wrapped once and the
callers never touch mbedTLS. The curve math is swappable (Monocypher or libsodium) behind
the same functions.

## Shape

- Free functions on `Bytes`, throwing `std::runtime_error` on failure, including a bad tag or padding: `src/crypto/cipher.h:7`
- AES-GCM with the 16-byte tag appended (Baileys `aesEncryptGCM`): `src/crypto/cipher.h:19`
- AES-CTR, AES-256 for 32-byte keys, AES-128 for 16-byte (SRTP): `src/crypto/cipher.h:25`
- Keyed HMAC object for hot paths (HKDF blocks, chain keys): `src/crypto/cipher.h:33`
- Streaming AES-CBC and SHA-256 for media files: `src/crypto/cipher.h:51`
- X25519 `sharedKey`, XEdDSA `sign`/`verify`, 33-byte `0x05` keys: `src/crypto/curve.h:4`, `src/crypto/curve.h:17`
- Backend choice (`BAILEYS_WITH_SODIUM`): `src/crypto/curve.h:23`

## Connected to

- **owns:** nothing stateful; `randomBytes` is the process CSPRNG (`src/crypto/cipher.h:10`)
- **owned-by:** none
- **joins:** [signal-session](../signal/signal-session.md), [noise-handler](../connection/noise-handler.md), [media](../messages/media.md), [srtp-rtp](../voip/srtp-rtp.md), [app-state-sync](../appstate/app-state-sync.md)
- **looks-like-but-is-not:** [tls-stream](../net/tls-stream.md): TLS uses mbedTLS directly, not these wrappers

## If you change this

- **Hits:** every interop vector (`tests/interop/*.json`) and the `cipher`, `curve`, `signal`, `media` suites; the Signal, Noise, media and call encryption that call it
- **Does not hit:** [tls-stream](../net/tls-stream.md) and its CA handling

## Surfaces

| Surface | Role |
|---|---|
| signal, noise, media, appstate, voip | call it |
| `tests/test_cipher.cpp`, `tests/test_curve.cpp` | known-answer tests |

## See

- Source: `src/crypto/cipher.h`, `src/crypto/curve.h`
