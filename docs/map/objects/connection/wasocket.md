---
type: object
cluster: connection
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: src/socket/socket.h
description: WASocket - one connection - threads, queries, stanza routing, login handlers, timers, end
---

# wasocket

`socket::WASocket` is one WhatsApp Web connection attempt (Baileys `makeSocket` in
`Socket/socket.ts`): it owns the WebSocket, the Noise session, the worker thread, pending
queries and the login handlers. The bottom of the layer chain ([socket-layers](socket-layers.md)).

## Why this shape

One instance is one connection: reconnecting means a new socket with the same `AuthState`, as
in Baileys, so no state machine has to survive a dead link. Handlers run on one worker thread
so ported handler code can block on `query()` like `await` in TypeScript, while replies are
routed to waiting queries from the I/O thread and never wait on the worker.

## Shape

- Threads: I/O (wa-ws), worker, scheduler, timer, QR: `src/socket/socket.h:81`, `src/socket/socket.h:332`, `src/socket/socket.h:340`, `src/socket/socket.h:351`
- `connect()` starts them: `src/socket/socket.cpp:179`; WebSocket callbacks wired in the constructor: `src/socket/socket.cpp:114`
- Noise handshake and incoming frames: `src/socket/socket.cpp:354`; replies to pending queries are resolved there, everything else is posted to the worker
- `query` = `sendQuery` + `awaitQuery` (several in flight without threads; a `PendingQuery` may outlive the socket, it holds the pending table weakly): `src/socket/socket.h:120`, `src/socket/socket.h:129`, `src/socket/socket.cpp:439`, `src/socket/socket.cpp:459`
- Stanza routing by Baileys' `CB:` keys: `onNode` `src/socket/socket.h:218`, `dispatch` `src/socket/socket.cpp:565`, registrations `src/socket/socket.cpp:688`
- Login: `handlePairSuccess` `src/socket/socket.cpp:767`, `handleSuccess` (pre-keys, passive, digest, "open") `src/socket/socket.cpp:790`
- `updateCreds` (persisted inline on the worker): `src/socket/socket.cpp:592`
- Timers: handshake deadline and keep-alive `src/socket/socket.cpp:1013`; `schedule` / `post` `src/socket/socket.h:241`, `src/socket/socket.h:250`
- `end()` fails pending queries and emits "close": `src/socket/socket.cpp:217`, `src/socket/socket.cpp:479`
- `DisconnectReason` codes: `src/socket/socket.h:54`; `connectTimings()`: `src/socket/socket.h:111`

## Connected to

- **owns:** [ws-client](ws-client.md), [noise-handler](noise-handler.md), [event-bus](event-bus.md) (`ev`), [event-buffer](event-buffer.md), the pending-query map
- **owned-by:** [socket-layers](socket-layers.md) (base class of all layers)
- **joins:** [auth-state](../auth/auth-state.md), [auth-creds](../auth/auth-creds.md), [login-payload](../auth/login-payload.md), [prekeys](../auth/prekeys.md), [config](config.md), [binary-codec](../binary/binary-codec.md)
- **looks-like-but-is-not:** [ws-client](ws-client.md) (the WebSocket only) and [socket-backends](../net/socket-backends.md) (OS sockets)

## If you change this

- **Hits:** every layer above it; threading rules in `src/socket/socket.h:81` that layers rely on (handlers may block on `query`); `tests/test_e2e.cpp` (login, reconnect policy, `SocketUtilities`); [connect-and-login](../../processes/connect-and-login.md), [pair-device](../../processes/pair-device.md), [reconnect](../../processes/reconnect.md)
- **Does not hit:** [net-connect](../net/net-connect.md) internals; [messages-send-socket](../messages/messages-send-socket.md) encryption

## Surfaces

| Surface | Role |
|---|---|
| apps | `connect`, `ev`, `query`/`sendQuery`, `end`, `logout`, `waitForClose`, `connectTimings` |
| layers | `onNode`, `post`, `schedule`, `httpOptions`, `updateCreds` |

## See

- Source: `src/socket/socket.h`, `src/socket/socket.cpp`
