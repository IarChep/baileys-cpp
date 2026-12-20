---
type: object
cluster: signal
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: src/signal/session_cipher.h
description: libsignal-node port - X3DH session builder, Double Ratchet cipher, session records in libsignal's JSON
---

# signal-session

The 1:1 half of the libsignal-node port: `SessionBuilder` (X3DH), `SessionCipher` (Double
Ratchet, message v3) and `SessionRecord`, which serializes in exactly libsignal-node's JSON.

## Why this shape

Records must move between Baileys and this library, so the record keeps libsignal-node's
JSON shape and even its insertion order of sessions (selection depends on it). Unlike
libsignal-node, the signed pre-key signature is verified, as X3DH requires.

## Shape

- `SessionCipher` (`encrypt`, `decryptWhisperMessage`, `decryptPreKeyWhisperMessage`): `src/signal/session_cipher.h:8`, `src/signal/session_cipher.h:17`
- `PreKeyBundle`, `SessionBuilder` (signature verified): `src/signal/session_builder.h:12`, `src/signal/session_builder.h:29`, `src/signal/session_builder.h:33`
- `SessionRecord` in libsignal-node's JSON, insertion order kept: `src/signal/session_record.h:13`, `src/signal/session_record.h:21`, `src/signal/session_record.h:112`
- `SignalStorage` the cipher reads through: `src/signal/storage.h:17`; `ProtocolAddress`: `src/signal/protocol_address.h:8`

## Connected to

- **owns:** session records (through storage)
- **owned-by:** [signal-repository](signal-repository.md)
- **joins:** [crypto](../core/crypto.md) (curve, HKDF, AES-CBC), [key-store](../auth/key-store.md) (`session`, `pre-key`, `identity-key`)
- **looks-like-but-is-not:** [sender-keys](sender-keys.md) (groups)

## If you change this

- **Hits:** `tests/test_signal.cpp`, `tests/test_signal_interop.cpp` (libsignal-node vectors via `tests/interop/`); every stored session of every app
- **Does not hit:** [lid-mapping](lid-mapping.md)

## Surfaces

| Surface | Role |
|---|---|
| `SignalRepository` | sole caller |

## See

- Source: `src/signal/session_cipher.h`, `src/signal/session_builder.h`, `src/signal/session_record.h`
