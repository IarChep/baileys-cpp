# Networking benchmarks: our clients vs IXWebSocket

`src/net` + `WsClient` + `utils::httpRequest` replaced IXWebSocket in the
library. These programs compare the two and show what each puts on the wire.

```bash
cmake -S . -B build-rel -G Ninja -DCMAKE_BUILD_TYPE=Release -DBAILEYS_BUILD_BENCH=ON
cmake --build build-rel --target net_bench wire_client
(cd tests/interop && npm ci)          # the servers are Node's ws/http/https
bench/run.py build-rel 5              # 5 alternating runs per client, medians
```

- `net_bench ours|ix ws|wss|http|https PORT`: one client against the servers
  of `servers.mjs`, run in their own Node process so the CPU time printed is
  the client's alone. Loopback, so the numbers show client overhead, not
  network speed.
- `wire_client ours|ix PORT`: the traffic Baileys makes (a WebSocket session
  with three binary frames, a media download, an upload) for comparing
  requests byte by byte, e.g. against a recording server.

## Results

4 vCPU Xeon @ 2.8 GHz, Release build, mbedTLS 3.6.7 on both sides, medians
of 5 runs. Throughput counts both directions of the echo.

| Scenario | ours | IXWebSocket |
|---|---:|---:|
| ws connect + upgrade | 0.3 ms | 1.6 ms |
| ws round trip 64 B, p50 / p99 | 84 / 192 µs | 81 / 192 µs |
| ws echo 1 KiB × 20 000 | 114 MiB/s, 0.39 s CPU | 18 MiB/s, 2.31 s CPU |
| ws echo 64 KiB × 2 000 | 659 MiB/s, 0.38 s CPU | 224 MiB/s, 6.32 s CPU |
| ws echo 1 MiB × 200 | 764 MiB/s | 550 MiB/s |
| wss connect (TCP + TLS 1.3 + upgrade) | 3.1 ms | 4.5 ms |
| wss round trip 64 B, p50 / p99 | 96 / 243 µs | 92 / 186 µs |
| wss echo 1 KiB × 20 000 | 74 MiB/s, 0.57 s CPU | 4.2 MiB/s, 9.47 s CPU |
| wss echo 64 KiB / 1 MiB | 189 / 193 MiB/s | 184 / 179 MiB/s |
| peak RSS, ws / wss run | 39 / 13 MiB | 177 / 30 MiB |
| http GET 1 KiB, sequential | 4 795 req/s | 380 req/s |
| http GET 64 MiB buffered / streamed | 309 / 2 900 MiB/s | 197 / 2 150 MiB/s |
| http POST 32 MiB | 719 MiB/s | 357 MiB/s |
| https GET 1 KiB, sequential | 327 req/s | 176 req/s |
| https GET 64 MiB buffered / streamed | 130 / 174 MiB/s | 106 / 173 MiB/s |
| https POST 32 MiB | 165 MiB/s | 118 MiB/s |

Round-trip latency is the same within noise (the p50/p99 order flips between
runs). With TLS both stop at the same ceiling, mbedTLS's record encryption.
Small messages are where they differ most: IXWebSocket spends CPU per
message, and more so with TLS.

WhatsApp traffic is small frames (tens of bytes to a few KiB) with a round
trip per query, plus media over HTTPS.

## What goes on the wire

Captured with a recording server, compared with Baileys (Node `ws` 8 +
`fetch`/`http`) and the former IXWebSocket-based client:

| | Baileys (Node) | ours | former IXWebSocket client |
|---|---|---|---|
| WS `Origin` | `https://web.whatsapp.com` | `https://web.whatsapp.com` | `ws://<host>:<port>` (IX's default: the socket URL) |
| WS `Sec-WebSocket-Extensions` | `permessage-deflate` offered | none | none |
| WS `User-Agent` | none | none | `ixwebsocket/11.4.4 …` |
| 70 000-byte message | one frame (64-bit length) | one frame | two frames (32 KiB fragments) |
| client frames masked, FIN, opcode 2 | yes | yes | yes |
| HTTP `Accept` | `*/*` | `*/*` | `*/*` |
| HTTP `User-Agent` | `node` | `baileys-cpp` | `ixwebsocket/…` |
| HTTP connection | keep-alive | close | close |

WhatsApp's frames are Noise-encrypted, so permessage-deflate would not
compress them; not offering it is allowed (RFC 6455 9.1). The server then
does not compress either.

Checked beyond the byte captures (tests/test_net.cpp):

- **RFC 6455:**
  - Fragmented messages, including a ping between fragments (answered with
    the same payload).
  - Length encodings at 0/125/126/65535/65536 bytes.
  - Frames split into single-byte TCP writes, and frames sent together with
    the 101 response.
  - Close echo, including a close without a code (1005).
  - Protocol errors fail the connection with 1002: RSV bits, a masked server
    frame, unknown opcodes, fragmented or oversized control frames, a stray
    continuation, a data frame inside a fragmented message, bad close codes
    or lengths.
  - Invalid UTF-8 in a text message or close reason fails with 1007.
  - Handshake checks: `Sec-WebSocket-Accept`, `Upgrade`, `Connection`, no
    unrequested extension or subprotocol. Header names and values are
    case-insensitive.
- **Interoperability:** echo against IXWebSocket's server and Node `ws`
  (strict frame validation, millions of frames in the benchmarks).
- **HTTP:**
  - Content-Length, chunked (extensions, trailers), and bodies read until
    close; chunked wins over Content-Length.
  - HTTP/1.0, 1xx interim responses, HEAD, gzip, redirects (303 and POST
    301/302 become GET).
  - Case-insensitive response headers; repeated fields are joined.
  - No fragment in the request target, no body headers on a GET.
- **TLS against OpenSSL's `s_server`:**
  - TLS 1.3 (TLS_CHACHA20_POLY1305_SHA256), and TLS 1.2
    (ECDHE-ECDSA-CHACHA20-POLY1305) against a 1.2-only server.
  - SNI is sent for host names and not for IP addresses (RFC 6066); IP
    hosts are checked against the certificate's iPAddress SAN.
  - A wrong CA, a wrong name or a missing IP SAN is rejected.
- **Proxies:** HTTP CONNECT, HTTPS CONNECT (TLS in TLS), SOCKS4a and SOCKS5,
  each with and without credentials. HTTPS also went through a real CONNECT
  proxy with a TLS-intercepting CA (the sandbox's), to GitHub.
