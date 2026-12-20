---
type: object
cluster: build
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: examples/CMakeLists.txt
description: Example programs and example_common (flags, QR/pairing-code login, reconnect loop)
---

# examples

`examples/`: small programs that use the public API the way an app would, sharing
`example_common` for flags, QR or pairing-code login and the reconnect loop. The only
outside consumer of the library inside this repository.

## Why this shape

Each example shows one job (quickstart, echo bot, command bot, groups, channels, media, history,
calls), so a reader finds a working pattern quickly; the login and reconnect loop is shared
because every app needs it and it is easy to get wrong.

## Shape

- `example_common`: `examples/CMakeLists.txt:1`; `examples/common/example.h`
- List of examples: `examples/CMakeLists.txt:7`
- Programs: `examples/quickstart.cpp`, `examples/echo_bot.cpp`, `examples/call_bot.cpp`, `examples/history_dump.cpp`, ...

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [socket-layers](../connection/socket-layers.md) (`makeWASocket`), [auth-state](../auth/auth-state.md), [event-bus](../connection/event-bus.md), [reconnect](../../processes/reconnect.md)
- **looks-like-but-is-not:** tests (examples are built, not run, by `check.sh`)

## If you change this

- **Hits:** the GCC configuration of `check.sh` (builds examples); README snippets that mirror them
- **Does not hit:** the library

## Surfaces

| Surface | Role |
|---|---|
| users | copy from them |

## See

- Source: `examples/`
