---
type: object
cluster: auth
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/auth/auth_state.h
description: AuthState (creds + key store) and MultiFileAuthState (useMultiFileAuthState)
---

# auth-state

`auth::AuthState` is Baileys' `AuthenticationState`: creds plus a key store. The app owns it
and hands it to every socket it creates; `MultiFileAuthState` is `useMultiFileAuthState`.

## Why this shape

The state outlives sockets: one socket per connection attempt, the same state across
reconnects. A folder in Baileys' format means a session can be paired with Baileys and used
here, or the other way round.

## Shape

- `AuthState{creds, keys}`: `src/auth/auth_state.h:10`
- `MultiFileAuthState` (folder with `creds.json` + one file per key): `src/auth/auth_state.h:17`; `saveCreds` `src/auth/auth_state.cpp:13`

## Connected to

- **owns:** [auth-creds](auth-creds.md), [key-store](key-store.md)
- **owned-by:** the app
- **joins:** [wasocket](../connection/wasocket.md) (holds a reference), [reconnect](../../processes/reconnect.md)
- **looks-like-but-is-not:** [config](../connection/config.md)

## If you change this

- **Hits:** every example's login loop (`examples/common/`); `tests/test_auth_state.cpp`
- **Does not hit:** [signal-repository](../signal/signal-repository.md) logic

## Surfaces

| Surface | Role |
|---|---|
| apps | create, pass to `makeWASocket`, `saveCreds` on `CredsUpdate` |

## See

- Source: `src/auth/auth_state.h`
