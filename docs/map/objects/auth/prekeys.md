---
type: object
cluster: auth
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: src/auth/prekeys.h
description: Pre-key generation, the signed pre-key node and the encrypt/set upload stanza
---

# prekeys

The pre-key half of Baileys `Utils/signal.ts`: generate what is missing, store it, and build
the `<iq xmlns="encrypt" type="set">` upload.

## Why this shape

Others encrypt the first message to us with a one-time pre-key from the server, so the server
must hold enough: 812 after first login, topped up when it reports 5 or fewer. Generated keys
are stored before upload and the creds counters move only after success.

## Shape

- `PreKeyUpdate` (counters to apply): `src/auth/prekeys.h:10`
- `xmppSignedPreKey`, `xmppPreKey`: `src/auth/prekeys.h:15`
- `getNextPreKeys`, `getNextPreKeysNode`: `src/auth/prekeys.h:18`, `src/auth/prekeys.h:24`
- Counts: `src/socket/socket.h:68`; upload on login `src/socket/socket.cpp:955`, `src/socket/socket.cpp:975`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [key-store](key-store.md), [auth-creds](auth-creds.md), [wasocket](../connection/wasocket.md), [messages-recv-socket](../messages/messages-recv-socket.md) (pre-key-low notification)
- **looks-like-but-is-not:** [signal-session](../signal/signal-session.md) building from someone else's bundle

## If you change this

- **Hits:** `tests/test_auth_state.cpp` (upload stanza); e2e first login (812 keys, 5 more on notification); [connect-and-login](../../processes/connect-and-login.md)
- **Does not hit:** [sender-keys](../signal/sender-keys.md)

## Surfaces

| Surface | Role |
|---|---|
| `WASocket` | uploads |

## See

- Source: `src/auth/prekeys.h`
