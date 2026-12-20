---
type: process
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
description: A closed socket is replaced by a new one with the same AuthState
consumes:
  - ../objects/connection/wasocket.md
  - ../objects/auth/auth-state.md
produces:
  - ../objects/connection/wasocket.md
---

# reconnect

A connection ends and the app decides from its code whether to open a new socket.

## Input → Movement → Output

Input: a socket that ended (server close, network loss, `end()`). Movement: `end()` fails pending queries and emits `close` with a status code; `waitForClose()` maps the code to `NextAction`. Output: the app destroys the socket and, on Reconnect, creates a new one with the same `AuthState`.

## Why this shape

Baileys has no in-socket reconnection and neither does this port: one socket per attempt keeps state machines simple. Codes that mean "this session is gone" (401, 403, 405, 411, 419, 440) must exit, or the app loops against a ban or a replaced session.

## Steps

1. `end()`: `src/socket/socket.cpp:217`; pending queries fail: `src/socket/socket.cpp:475`.
2. Code -> action: `actionForDisconnect` `src/socket/socket.cpp:50`; `NextAction` `src/socket/socket.h:73`.
3. `waitForClose()`: `src/socket/socket.cpp:206`.
4. The app's loop: `examples/common/example.cpp:179`, `examples/common/example.cpp:190`.

## If you change this

- **Hits:** e2e reconnect-policy tests; every app's main loop
- **Does not hit:** [auth-creds](../objects/auth/auth-creds.md) (kept as is)

## Surfaces

| Surface | Role |
|---|---|
| apps | `waitForClose()`, `registerSocketEndHandler` |

## See

- Objects: [wasocket](../objects/connection/wasocket.md), [auth-state](../objects/auth/auth-state.md), [examples](../objects/build/examples.md)
- Source: `src/socket/socket.cpp`, `examples/common/example.cpp`
