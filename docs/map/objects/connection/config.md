---
type: object
cluster: connection
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: src/config.h
description: auth::Config (Baileys SocketConfig) - every socket option, grouped as Baileys groups them
---

# config

`auth::Config` is Baileys' `SocketConfig`: URL, TLS, proxies, IP family, timeouts, message
and history behaviour, media, pluggable caches, the Signal layer and the logger. Passed by
value to `makeWASocket`.

## Why this shape

Field names follow `SocketConfig` so Baileys users find them; options with no Baileys
counterpart say "Not in Baileys". Caches are `utils::CacheStore` so apps can share or persist
them; unset means the in-memory default.

## Shape

- `Config`: `src/config.h:58`; `Browsers` presets: `src/config.h:33`
- Connection: `waWebSocketUrl` `src/config.h:68`, `tlsCaFile` `src/config.h:72`, `agent` `src/config.h:77`, `ipFamily` `src/config.h:81`, `fetchAgent` `src/config.h:84`, timeouts `src/config.h:90`
- Messages and history: `src/config.h:105`, `src/config.h:120`; media and `mediaCache`: `src/config.h:128`
- Pluggable caches incl. `addressCache`: `src/config.h:150`, `src/config.h:163`
- `makeSignalRepository`: `src/config.h:168`; `logger`: `src/config.h:176`

## Connected to

- **owns:** nothing (plain data)
- **owned-by:** [wasocket](wasocket.md) (`cfg_`), read by every layer through `config()`
- **joins:** [ws-client](ws-client.md) and [http-client](../net/http-client.md) (filled from it), [logger](../core/logger.md), [signal-repository](../signal/signal-repository.md)
- **looks-like-but-is-not:** `net::ConnectOptions`, `WsOptions`, `HttpOptions`: per-call options the socket derives from it

## If you change this

- **Hits:** the layer that reads the field; README "Writing an application" (Configuration); `examples/common/` (`--proxy`)
- **Does not hit:** `AuthState` ([auth-state](../auth/auth-state.md)): credentials are not config

## Surfaces

| Surface | Role |
|---|---|
| apps | fill it |
| every layer | read it |

## See

- Source: `src/config.h`
