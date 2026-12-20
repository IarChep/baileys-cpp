---
type: object
cluster: auth
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: src/auth/validate_connection.h
description: ClientPayload for registration/login, pairing QR string, pairing code, pair-success handling
---

# login-payload

Port of Baileys `Utils/validate-connection.ts` and companion registration: what the client
sends inside the Noise handshake, and how a `pair-success` turns into creds.

## Why this shape

The server decides "new device" vs "known device" from the payload alone: registration when
`creds.me` is unset, login otherwise. The QR string format is exact, since the phone parses it.

## Shape

- `generateRegistrationNode` / `generateLoginNode`: `src/auth/validate_connection.h:15`; chosen at `src/socket/socket.cpp:371`
- QR data (`https://wa.me/settings/linked_devices#...`): `src/auth/validate_connection.h:18`
- Platform ids from `Config::browser`: `src/auth/validate_connection.h:23`
- Pairing code (Crockford, PBKDF2 key, ephemeral): `src/auth/validate_connection.h:30`
- `configureSuccessfulPairing` (ADV HMAC, account signature, device signature): `src/auth/validate_connection.h:61`; used at `src/socket/socket.cpp:771`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [auth-creds](auth-creds.md), [config](../connection/config.md) (`browser`, `syncFullHistory`, `countryCode`), [wasocket](../connection/wasocket.md)
- **looks-like-but-is-not:** [noise-handler](../connection/noise-handler.md) (carries the payload, does not build it)

## If you change this

- **Hits:** `tests/test_validate_connection.cpp`; e2e pairing (`PairThenReloginFromDisk`, `PairsWithPairingCode`, `BadPairingHmacIsFatalAndNotPersisted`); [pair-device](../../processes/pair-device.md)
- **Does not hit:** [key-store](key-store.md)

## Surfaces

| Surface | Role |
|---|---|
| `WASocket` | sole caller |

## See

- Source: `src/auth/validate_connection.h`
