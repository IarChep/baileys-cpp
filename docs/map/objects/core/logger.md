---
type: object
cluster: core
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: src/logger.h
description: Log levels, the global sink and per-socket sinks (ThreadSinkScope)
---

# logger

Baileys' pino `logger` in miniature: leveled messages to stderr, to a global sink, or to the
socket's own `Config::logger`.

## Why this shape

Several sockets can live in one process, each with its own logger, without passing a logger
through every function: the socket installs its sink as a thread-local on the threads it owns
(`ThreadSinkScope`). The price: a thread the socket did not start logs to the global sink.

## Shape

- `Level`, `setLevel`, `WA_LOG_LEVEL` env (default warn): `src/logger.h:5`, `src/logger.h:11`
- Global `setSink`: `src/logger.h:17`
- `ThreadSinkScope`: `src/logger.h:22`; resolution order in `write`: `src/logger.cpp:39`
- Installed on the worker and scheduler threads: `src/socket/socket.cpp:183`; on the WebSocket I/O thread: `src/socket/ws_client.cpp` (`run()`)
- The socket's serialized sink built from `Config::logger`: `src/socket/socket.cpp:76`

## Connected to

- **owns:** the thread-local sink pointer
- **owned-by:** none
- **joins:** [wasocket](../connection/wasocket.md), [ws-client](../connection/ws-client.md), [config](../connection/config.md)
- **looks-like-but-is-not:** WAM ([wam](wam.md)): analytics sent to WhatsApp, not logs

## If you change this

- **Hits:** any new thread started for a socket must install `ThreadSinkScope(&logSink_)` or its logs leave `Config::logger`
- **Does not hit:** [event-bus](../connection/event-bus.md)

## Surfaces

| Surface | Role |
|---|---|
| apps | `Config::logger`, `log::setSink`, `WA_LOG_LEVEL` |
| examples | `--verbose` sets the level |

## See

- Source: `src/logger.h`, `src/logger.cpp`
