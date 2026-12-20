---
type: object
cluster: net
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: src/net/tls.cpp
description: TLS client sessions over a Stream (mbedTLS) and the CA bundle parsed once per process
---

# tls-stream

`TlsStream` wraps any `Stream` in an mbedTLS client session (`net::startTls`): SNI,
certificate and host-name checks, and a non-blocking record layer.

## Why this shape

mbedTLS cannot read the OS trust store, so the CA bundle comes from `Config::tlsCaFile` (PEM
path, PEM text, `NONE`) or probed Linux paths, and is parsed once and shared read-only (a
~140-certificate bundle costs a phone hundreds of ms). An IP host cannot go into SNI (RFC
6066), so for IPs the address is checked after the handshake.

## Shape

- Shared CA chain, one entry per PEM text or file (re-read on size/time change): `src/net/tls.cpp:53`
- `TlsStream`: `src/net/tls.cpp:81`; chain attached at `src/net/tls.cpp:164`
- IP host verification after the handshake: `src/net/tls.cpp:184`
- Handshake with `NetTimeout` on the deadline: `src/net/tls.cpp:199`, `src/net/tls.cpp:204`
- Public entry `startTls` and `resolveTlsCaFile`: `src/net/net.h:170`, `src/net/net.h:112`

## Connected to

- **owns:** the CA cache
- **owned-by:** [net-connect](net-connect.md)
- **joins:** [crypto](../core/crypto.md) (only `initPsaOnce`, shared with DTLS: `src/net/net.h:115`)
- **looks-like-but-is-not:** DTLS of calls ([relay-link](../voip/relay-link.md)) and the Noise layer ([noise-handler](../connection/noise-handler.md)), which pins WhatsApp's own certificate chain inside the TLS tunnel

## If you change this

- **Hits:** every wss:// and https:// connection; `tests/test_net.cpp` TLS cases (CA, host name, `NONE`, TLS-in-TLS proxy)
- **Does not hit:** [noise-handler](../connection/noise-handler.md) certificate pinning

## Surfaces

| Surface | Role |
|---|---|
| apps | `Config::tlsCaFile` (README "Writing an application", Configuration) |

## See

- Source: `src/net/tls.cpp`
