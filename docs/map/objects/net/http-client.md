---
type: object
cluster: net
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/utils/http.h
description: HTTP/1.1 client for media, link previews and version fetch; keep-alive pool
---

# http-client

`utils::httpRequest`: a small HTTP/1.1 client over `net::connect` (TLS, proxies, redirects,
chunked, gzip, streaming), used for media upload/download, link previews and version fetches.

## Why this shape

Baileys uses `fetch` with `fetchAgent`; here one function with `HttpOptions` covers it.
Media hosts serve many requests, so idle connections are pooled per scheme, host, proxy, CA
bundle and IP family; the family is in the key so a connection made under one setting is never
reused under another.

## Shape

- `HttpOptions` (headers, CA, timeout, redirects, proxy, decompress, keepAlive, addressCache, ipFamily, onSent): `src/utils/http.h:22`
- `HttpResult`, `httpRequest`: `src/utils/http.h:51`, `src/utils/http.h:61`
- Idle pool, 60 s: `src/utils/http.cpp:131`, `src/utils/http.cpp:143`, `src/utils/http.cpp:159`; pool key `src/utils/http.cpp:188`
- The socket's defaults from `Config`: `WASocket::httpOptions` (`src/socket/socket.h:236`)

## Connected to

- **owns:** the idle connection pool
- **owned-by:** none
- **joins:** [net-connect](net-connect.md), [media](../messages/media.md), [media-helpers](../messages/media-helpers.md) (link previews), [config](../connection/config.md) (`fetchAgent`, `options.headers`)
- **looks-like-but-is-not:** [ws-client](../connection/ws-client.md): the WebSocket has its own connect and retries

## If you change this

- **Hits:** `tests/test_net.cpp` HTTP cases; media upload/download e2e (`tests/test_e2e.cpp`); every option struct that builds `HttpOptions` (`MediaDownloadOptions`, `MessageGenerationOptions`, `UrlInfoOptions`)
- **Does not hit:** [ws-client](../connection/ws-client.md)

## Surfaces

| Surface | Role |
|---|---|
| media, link previews, `fetchLatestWaWebVersion` | callers |

## See

- Source: `src/utils/http.h`, `src/utils/http.cpp`
