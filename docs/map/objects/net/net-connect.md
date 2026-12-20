---
type: object
cluster: net
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/net/net.h
description: net::connect - TCP race (Happy Eyeballs), remembered addresses, ipFamily, proxies, NetError/NetTimeout
---

# net-connect

`net::connect` opens a `Stream` to host:port: TCP (directly or through a proxy) with TLS on
top when asked. Everything above it - the WebSocket and HTTP - reaches the network here.

## Why this shape

Tuned for slow mobile links without threads: addresses are raced on one `poll` (RFC 8305, a
dead IPv6 route costs 250 ms), the address that answered last time is dialled before DNS
(DNS on mobile stalls for seconds), and timeouts are a distinct type so callers can retry a
stall but not a refusal. Every wait is cancellable from another thread through `CancelScope`.

## Shape

- `NetError`, `NetTimeout` (a stall, safe to retry): `src/net/net.h:18`, `src/net/net.h:23`
- `IpFamily` (Any / V4 / V6) and what it limits: `src/net/net.h:36`
- `Stream` (non-blocking read/write, `hasPending` for TLS): `src/net/net.h:71`
- `waitFd`, `CancelScope`: `src/net/net.h:84`, `src/net/net.h:89`
- `ConnectOptions` (proxy, tlsCaFile, addressCache, ipFamily): `src/net/net.h:117`
- `AddressCache` and the process-wide default (6 h): `src/net/net.h:139`, `src/net/net.h:143`, `src/net/net.cpp:542`
- `ConnectTimes` out-parameter: `src/net/net.h:147`; `connect`: `src/net/net.h:155`, `src/net/net.cpp:556`
- The race: `connectFirst` `src/net/net.h:165`; constants `src/net/net.cpp:214`; `race` `src/net/net.cpp:279`
- Remembered address, then DNS, then race: `tcpConnect` `src/net/net.cpp:355`
- Proxies: HTTP CONNECT `src/net/net.cpp:414`, SOCKS5 `src/net/net.cpp:437`, SOCKS4 `src/net/net.cpp:512`

## Connected to

- **owns:** the default address cache
- **owned-by:** none
- **joins:** [socket-backends](socket-backends.md) (every OS call), [tls-stream](tls-stream.md) (`startTls`), [ws-client](../connection/ws-client.md), [http-client](http-client.md), [config](../connection/config.md) (`addressCache`, `ipFamily`, `agent`, `fetchAgent`)
- **looks-like-but-is-not:** the VoIP relay link ([relay-link](../voip/relay-link.md)): UDP straight on `net::sock`, not `connect`

## If you change this

- **Hits:** [ws-client](../connection/ws-client.md) retry (keys on `NetTimeout`), [http-client](http-client.md); `tests/test_net.cpp` (race, remembered address, ipFamily, every proxy kind); the `poll` entry count every backend must take ([socket-backends](socket-backends.md))
- **Does not hit:** [noise-handler](../connection/noise-handler.md), [wasocket](../connection/wasocket.md) beyond the timings it reports

## Surfaces

| Surface | Role |
|---|---|
| `WsClient`, `httpRequest` | callers |
| apps | `Config::agent`, `fetchAgent`, `addressCache`, `ipFamily` |

## See

- Source: `src/net/net.h`, `src/net/net.cpp`
