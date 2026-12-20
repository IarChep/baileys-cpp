---
type: object
cluster: net
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: src/net/sockets.h
description: The OS socket seam - resolve, TCP, UDP, poll, wake pair; posix, win32, symbian backends
---

# socket-backends

`net::sock`: every OS networking call the library makes goes through `src/net/sockets.h`,
implemented by one backend file chosen by `BAILEYS_NET_BACKEND`.

## Why this shape

The library targets Linux/Android/macOS, Windows (including WP8.1) and Symbian; nothing else
includes a platform socket header, so a port is one `.cpp` that passes `tests/test_sockets.cpp`.
Sockets are plain `int` fds so the rest of the library and its users stay platform-free.

## Shape

- The contract (non-blocking, no SIGPIPE, error codes opaque): `src/net/sockets.h:2`
- Backend selection: `src/net/sockets.h:6`, `cmake/BaileysConfig.cmake:29`
- `resolve` / `parseIp` / `Address`: `src/net/sockets.h:52`, `src/net/sockets.h:62`
- TCP `open`/`connect`/`recv`/`send`/`socketError`: `src/net/sockets.h:69`
- UDP `openUdp`/`sendTo`/`recvFrom` (calls): `src/net/sockets.h:84`
- `poll` (at least 8 entries) and the wake pair: `src/net/sockets.h:94`, `src/net/sockets.h:105`, `src/net/sockets.h:111`
- Backends: `src/net/sockets_posix.cpp`, `src/net/sockets_win32.cpp`, `src/net/sockets_symbian.cpp`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [net-connect](net-connect.md) (TCP), [relay-link](../voip/relay-link.md) (UDP: `src/voip/relay.cpp:34`, `src/voip/dtls.cpp:112`), [ws-client](../connection/ws-client.md) (wake pair)
- **looks-like-but-is-not:** [wasocket](../connection/wasocket.md) ("socket" in Baileys' sense)

## If you change this

- **Hits:** all three backends must change together; `tests/test_sockets.cpp`; the README section "Porting to a platform"; Symbian and win32 are compile-checked only
- **Does not hit:** [tls-stream](tls-stream.md)

## Surfaces

| Surface | Role |
|---|---|
| ports to a new OS | implement the header |

## See

- Source: `src/net/sockets.h`
