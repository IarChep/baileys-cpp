---
type: object
cluster: connection
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: src/socket/ws_client.h
description: WsClient - the WebSocket (RFC 6455) under the socket, its I/O thread and stalled-connect retries
---

# ws-client

`socket::WsClient`: the binary WebSocket client one socket uses, with one I/O thread per
connection that connects, upgrades, reads frames and writes queued ones.

## Why this shape

No reconnection inside: Baileys reconnects with a new socket, so the client fires `onClose`
exactly once per `connect()`. A stalled connect step (a lost packet on a mobile link) is
begun again on a fresh connection, but only on `NetTimeout`, never on a refusal; `close()`
aborts a connect in progress through the wake pair and `CancelScope`.

## Shape

- `WsOptions` (CA, proxy, origin, headers, timeout, `connectAttemptMs`, `addressCache`, `ipFamily`, logger): `src/socket/ws_client.h:29`, `src/socket/ws_client.h:43`
- Threading contract: `src/socket/ws_client.h:55`
- `connect` / `send` / `close`, callbacks: `src/socket/ws_client.h:65`, `src/socket/ws_client.h:79`
- `connectTimes()` per attempt: `src/socket/ws_client.h:70`
- `run()`: cancel scope, attempts loop, retry on `NetTimeout`: `src/socket/ws_client.cpp:233`, `src/socket/ws_client.cpp:252`, `src/socket/ws_client.cpp:270`
- HTTP upgrade: `src/socket/ws_client.cpp:125`; frame loop: `src/socket/ws_client.cpp:329`

## Connected to

- **owns:** the I/O thread, the stream, the wake pair
- **owned-by:** [wasocket](wasocket.md) (`ws_`: `src/socket/socket.h:296`)
- **joins:** [net-connect](../net/net-connect.md), [noise-handler](noise-handler.md) (bytes go there via `onBytes`)
- **looks-like-but-is-not:** IXWebSocket in `third_party/`: the client this replaced, now leftover (tests' echo server and `bench/` only)

## If you change this

- **Hits:** `tests/test_net.cpp` WebSocket cases (echo, close codes, cancellation, stalled and refused connects); [wasocket](wasocket.md) `connectTimings`; `bench/` latency numbers
- **Does not hit:** [http-client](../net/http-client.md)

## Surfaces

| Surface | Role |
|---|---|
| `WASocket` | sole owner |
| `bench/net_bench.cpp` | measures it against IXWebSocket |

## See

- Source: `src/socket/ws_client.h`, `src/socket/ws_client.cpp`
