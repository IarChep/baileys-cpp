---
type: object
cluster: auth
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: src/auth/creds.h
description: AuthCreds (creds.json) - identity keys, registration, me, pre-key counters, account
---

# auth-creds

`auth::AuthCreds` is Baileys' `AuthenticationCreds`, stored as `creds.json` in Baileys' own
JSON shape (BufferJSON), so an auth folder moves between Baileys and this library.

## Why this shape

Interchangeability with Baileys is the constraint: field names and JSON encoding are
Baileys', and `credsFromJson` still reads the older M1 format. Fields Baileys keeps as
opaque JSON (`processedHistoryMessages`, `additionalData`) stay raw text so they round-trip.

## Shape

- `AuthCreds` fields (noise key, identity, signed pre-key, registrationId, `me`, `account`, pre-key counters, `lastPropHash`, `routingInfo`, ...): `src/auth/creds.h:40`
- `initAuthCreds`, `signedKeyPair`: `src/auth/creds.h:68`
- JSON both ways, M1 reader: `src/auth/creds.h:72`; file I/O (atomic, 0600): `src/auth/creds.h:77`
- Mutated only through `WASocket::updateCreds`, which emits `CredsUpdate`: `src/socket/socket.cpp:585`

## Connected to

- **owns:** nothing
- **owned-by:** [auth-state](auth-state.md)
- **joins:** [login-payload](login-payload.md) (registration vs login payload), [prekeys](prekeys.md) (counters), [noise-handler](../connection/noise-handler.md) (`noiseKey`, `routingInfo`), [wasocket](../connection/wasocket.md)
- **looks-like-but-is-not:** [key-store](key-store.md): sessions and pre-keys live there, not in creds

## If you change this

- **Hits:** `tests/test_creds.cpp`, `tests/test_auth_state.cpp` (round-trip to Baileys' exact JSON, Baileys reads a C++ folder via `tests/interop/check_auth_folder.mjs`); every app's saved `creds.json`
- **Does not hit:** [config](../connection/config.md)

## Surfaces

| Surface | Role |
|---|---|
| apps | persist on `CredsUpdate` (`saveCreds`) |
| `WASocket` | reads and updates |

## See

- Source: `src/auth/creds.h`, `src/auth/creds_store.cpp`
