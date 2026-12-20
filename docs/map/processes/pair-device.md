---
type: process
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
description: First login: QR or pairing code, pair-success, creds saved, restart (515)
consumes:
  - ../objects/auth/auth-state.md
  - ../objects/auth/login-payload.md
  - ../objects/connection/config.md
produces:
  - ../objects/auth/auth-creds.md
---

# pair-device

A device with no account becomes a linked device of a phone.

## Input → Movement → Output

Input: fresh `AuthCreds` (`initAuthCreds`) with no `me`. Movement: the registration payload goes inside Noise, the server sends QR refs (or the app asks for a pairing code), the phone scans, the server sends `pair-success`, the device signs and stores its identity. Output: `creds.me` and `account` saved, the server closes with 515 and the app reconnects as a known device.

## Why this shape

The 515 restart is how WhatsApp ends pairing: the same connection never becomes "open", so the reconnect loop is part of pairing, not an error path. A bad ADV HMAC must not be persisted, or the next login would present a broken identity.

## Steps

1. Registration payload, since `creds.me` is unset: `src/socket/socket.cpp:371`.
2. `pair-device` stanza with refs: `src/socket/socket.cpp:713`; the QR thread rotates them (60 s, then 20 s): `src/socket/socket.cpp:741`, `src/socket/socket.cpp:750`.
3. Or a pairing code: `requestPairingCode` `src/socket/socket.cpp:599`.
4. `pair-success`: `configureSuccessfulPairing` verifies HMAC and signatures, `updateCreds` stores `me`/`account`, `ConnectionUpdate{isNewLogin}`: `src/socket/socket.cpp:760`, `src/auth/validate_connection.h:61`.
5. Server closes with 515 (`kRestartRequired`, `src/socket/socket.h:61`); policy says Reconnect: `src/socket/socket.cpp:59`.

## If you change this

- **Hits:** e2e `PairThenReloginFromDisk`, `PairsWithPairingCode`, `BadPairingHmacIsFatalAndNotPersisted`; `examples/common/example.cpp` (QR rendering)
- **Does not hit:** [send-message](send-message.md)

## Surfaces

| Surface | Role |
|---|---|
| apps | `ConnectionUpdate.qr`, `requestPairingCode`, save creds on `CredsUpdate` |

## See

- Objects: [wasocket](../objects/connection/wasocket.md), [login-payload](../objects/auth/login-payload.md), [auth-creds](../objects/auth/auth-creds.md)
- Source: `src/socket/socket.cpp`
