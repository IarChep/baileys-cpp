---
type: process
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
description: Relogin: WebSocket, Noise, login payload, success, pre-keys, open
consumes:
  - ../objects/connection/config.md
  - ../objects/auth/auth-state.md
  - ../objects/net/net-connect.md
produces:
  - ../objects/connection/event-bus.md
---

# connect-and-login

A known device opens a session: from `connect()` to `connection: "open"`.

## Input → Movement → Output

Input: `Config` and an `AuthState` with `creds.me`. Movement: the WebSocket connects (address race, TLS, upgrade), Noise runs with the login payload, the server answers `success`, and the socket uploads pre-keys if needed, goes passive-active, digests the key bundle and emits open. Output: `ConnectionUpdate{connection: open}` and init queries (props, blocklist, privacy) in flight.

## Why this shape

The order after `success` is Baileys': pre-keys before `passive active`, because the server starts delivering offline messages after it and those need our pre-keys; `open` is emitted last so apps never send on a half-ready session. A stalled TCP/TLS connect is retried inside `WsClient`, not by the app.

## Steps

1. `connect()` starts threads and the WebSocket: `src/socket/socket.cpp:179`.
2. Address race, remembered address, TLS: `src/net/net.cpp:355`, `src/net/net.cpp:556`; stalled attempts retried: `src/socket/ws_client.cpp:252`.
3. On open, the Noise client hello: `src/socket/socket.cpp:114`; handshake and login payload: `src/socket/socket.cpp:354`, `src/socket/socket.cpp:371`.
4. Handshake deadline (`connectTimeoutMs`) on the timer thread: `src/socket/socket.cpp:1013`.
5. `success`: pre-keys, passive active, digest, creds LID, open: `src/socket/socket.cpp:790`, `src/socket/socket.cpp:975`.
6. Init queries sent together, awaited one by one: `src/socket/chats.cpp:168`.

## If you change this

- **Hits:** every e2e test (all start here); `connectTimings()`; [reconnect](reconnect.md)
- **Does not hit:** [pair-device](pair-device.md) steps after `pair-success`

## Surfaces

| Surface | Role |
|---|---|
| apps | `connect()`, `waitForConnectionUpdate`, `connectTimings()` |

## See

- Objects: [wasocket](../objects/connection/wasocket.md), [ws-client](../objects/connection/ws-client.md), [noise-handler](../objects/connection/noise-handler.md), [prekeys](../objects/auth/prekeys.md), [net-connect](../objects/net/net-connect.md)
- Source: `src/socket/socket.cpp`
