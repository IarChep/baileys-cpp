# Benchmarks

- [Library under load](#library-under-load): `load_bench` (the whole
  client against a fake server) and `micro_bench` (bulk CPU paths).
- [Networking](#networking-our-clients-vs-ixwebsocket): our WebSocket/HTTP
  clients against IXWebSocket, and what they put on the wire.
- [SCTP](#sctp-srcsctp-vs-usrsctp): `sctp_bench`, our stack against usrsctp.
- [MLow](#mlow-srcvoipmlow-vs-whatsapp-rust): `mlow_bench`, our codec against whatsapp-rust's.

## Library under load

```bash
cmake -S . -B build-rel -G Ninja -DCMAKE_BUILD_TYPE=Release -DBAILEYS_BUILD_BENCH=ON
cmake --build build-rel --target load_bench micro_bench
build-rel/bench/load_bench recv       --peers 200 --msgs 30 --store memory
build-rel/bench/load_bench recv-group --groups 10 --senders 20 --msgs 25
build-rel/bench/load_bench send-group --members 256 --devices 2
build-rel/bench/load_bench history    --chats 1000 --msgs 20
build-rel/bench/micro_bench           # app-state snapshot, media crypto, WABinary
```

`load_bench` pairs a fresh account with the E2E tests' fake WhatsApp server
(tests/fake_wa_server.h), then drives the real socket over loopback:
incoming 1:1 messages (first `pkmsg` per contact, then `msg`), group
messages (`skmsg`), a group send to N members × M devices, and an inline
history sync. Ciphertexts are prepared before the clock starts. It prints
the CPU time of each thread; the library's are named `wa-worker`, `wa-ws`,
`wa-sched`, `wa-timer`. `--store` picks the key store: `memory`, `file`
(MultiFileAuthState), `file-nosync` (FileKeyStoreOptions::fsync off), with
`-cached` for a CacheableKeyStore in front.

To profile one phase: `BENCH_PROFILE="group skmsg" valgrind --tool=callgrind
--instr-atstart=no --separate-threads=yes build/bench/load_bench recv-group`
(a RelWithDebInfo build gives file:line).

### Results

4 vCPU Xeon @ 2.8 GHz (AVX2, no SHA-NI), Release, memory key store, medians
of 3 runs. "Before" is the state before the profiling pass (commit 5174c17).

| Scenario | before | Monocypher (default) | `BAILEYS_WITH_SODIUM` |
|---|---:|---:|---:|
| 1:1, first message per contact (`pkmsg`) | 790/s | 960/s | 1 600/s |
| 1:1, established session (`msg`) | 6 760/s | 7 860/s | 8 300/s |
| group, first message per sender | 740/s | 745/s | 1 280/s |
| group (`skmsg`) | 2 790/s | 3 180/s | 4 620/s |
| history sync, 1 000 chats × 20 messages | 0.244 s | 0.141 s | 0.147 s |
| group send to 512 devices, first (sessions set up) | 0.50 s | 0.39 s | 0.20 s |
| group send, keys known | 1.5 ms | 1.6 ms | 1.5 ms |

| Primitive | before | Monocypher | libsodium |
|---|---:|---:|---:|
| key pair | 115 µs | 59 µs | 37 µs |
| X25519 | 105 µs | 105 µs | 39 µs |
| XEdDSA sign | 108 µs | 104 µs | 42 µs |
| XEdDSA verify | 153 µs | 146 µs | 58–70 µs |
| HMAC-SHA256, 100 B | 1.62 µs | 1.45 µs | |

Where the time goes (callgrind, worker thread):

- **1:1 `msg`**, ~340k instructions each (466k before): SHA-256 ~30% (about
  25 compressions: chain key, HKDF, MAC), the session record's JSON parse
  and write ~20% (Baileys' storage format), events and receipts the rest.
- **Group `skmsg`**: the sender's XEdDSA signature check is 60% with
  libsodium, 75% with Monocypher.
- **First message of a contact**: X3DH and the first ratchet step, 4–5
  X25519 operations (70%).
- **File key store**: one file write per message (the session). With
  `fsync` (the default) that is ~0.4 ms here and several ms on SD
  cards/eMMC; without it the rename stays atomic but a power cut can lose
  the last seconds of key updates (Baileys never syncs).
- **Media**: encryption is bound by its three SHA-256 passes (file hash, MAC,
  encrypted-file hash): 61 MiB/s encrypt, 199 MiB/s decrypt here. mbedTLS
  uses the ARMv8 SHA-256 instructions where the CPU has them.
- `micro_bench`: an app-state snapshot decodes at ~60k records/s; a 1 024-member
  group stanza decodes in ~0.4 ms, a message stanza in 0.7 µs.

What changed: the event buffer moves events instead of copying them (and
emit(E&&) hands temporaries over), the creds are shared as an immutable
snapshot instead of copied per message, HMAC-SHA256 keeps the key's inner
and outer state (HKDF and chain keys reuse it), X25519 public keys come
from the Edwards fixed-base comb, the Edwards form of a sender's signing
key is cached, history sync moves messages out of the parsed protobuf, and
libsodium can take over the curve math.

## Networking: our clients vs IXWebSocket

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

## SCTP: src/sctp vs usrsctp

```bash
cmake -S . -B build-rel -G Ninja -DCMAKE_BUILD_TYPE=Release -DBAILEYS_BUILD_BENCH=ON \
      -DBAILEYS_SCTP_REFERENCE_TESTS=ON
cmake --build build-rel --target sctp_bench
build-rel/bench/sctp_bench --mib 1024     # also --only ours|usrsctp, --only-workload bulk1k|...
SCTP_BENCH_PROFILE=samples.txt build-rel/bench/sctp_bench ...  # program counters, 1 kHz
```

Both stacks run the same workload in one process pinned to one core, each side
answering after every datagram, as a real transport does. CPU time covers
sender, receiver and the shared harness. No DTLS, no sockets, no latency. Medians
of 5 runs, 1 GiB (a quarter of it under loss), GCC 16.2 `-O2`, usrsctp `c625e21950`:

| Workload | ours, ns/msg | usrsctp, ns/msg | ours / usrsctp | plan's aim |
|---|---:|---:|---:|---|
| bulk, 1 KiB messages | 543 | 2202 | 0.25 (1886 vs 465 MB/s) | 4.0x, aim 1.5x |
| bulk, 16 KiB messages | 9744 | 32173 | 0.30 (1681 vs 509 MB/s) | 3.3x, aim 1.5x |
| 64 B unordered, no retransmission | 184 | 469 | 0.39 | aim <= 0.7 |
| ping-pong, 100 B | 883 | 2229 | 0.40 | aim <= 0.7 |
| bulk 1 KiB, 1 % loss | 1304 | 2431 | 0.54 | |
| bulk 16 KiB, 1 % loss | 14237 | 33886 | 0.42 | |

| Memory | ours | usrsctp | |
|---|---:|---:|---|
| one idle association | 17.5 KiB | 9.5 KiB | **aim missed** |
| 1000 queued 1 KiB messages | 1.16 MB | 1.49 MB | usrsctp's figure scaled up: it took 256 |

Read these with care:

- usrsctp spends 42 % of its time in software CRC32C, we use the CPU's
  instruction (24 %). A hardware CRC would save usrsctp roughly a third of its CPU,
  so our lead here is partly that; on a CPU without the instruction it shrinks.
- Ours talks I-DATA to itself, usrsctp DATA to itself: 4 bytes per chunk.
- The harness is in both columns. DTLS, sockets and the codec are in neither:
  these numbers say nothing about the CPU of a whole call.
- Idle memory stays above usrsctp's; not broken down further. Accepted for now:
  it is one association per call.

The steady state allocates nothing (`Sctp.SteadyStateAllocatesNothing`, plain
and fragmented): containers and buffers of the data path come from one
`std::pmr::unsynchronized_pool_resource` per association, which keeps its memory
until the association goes. What the profile asked for: three-lane CRC32C,
no per-packet scan of the send queue for expired messages, a once-only
scheduler pick per chunk, delivering whole in-order messages straight from the
packet, and the TSN bitmap only once there is a gap.

## MLow (src/voip/mlow) vs whatsapp-rust

```bash
cmake -S . -B build-rel -DCMAKE_BUILD_TYPE=Release -DBAILEYS_MLOW_RUST_REFERENCE=ON \
  -DBAILEYS_MLOW_FIXTURES=ON   # or -DBAILEYS_MLOW_FIXTURES_DIR=<local corpus>
cmake --build build-rel --target mlow_bench
build-rel/tests/voip/mlow/mlow_bench 20
```

Encodes the corpus' `synth_mic.raw` (110 frames of speech-like archetypes,
noise and silence) with a fresh encoder, then decodes the packets with a fresh
decoder, 20 times; µs per 60 ms frame. The Rust row times
`wacore::voip::mlow` @ 0d1373a8 in the reference harness (`cargo --release`,
same loop, same frames, timed inside the harness so the pipe is not counted).
Both build for the baseline x86-64 target (no `-march`). The outputs are the
same bits (`MlowDiff.*`), so this compares the same work.

AMD Ryzen 5 5600U, GCC 16.2 `-O3`, `-ffp-contract=off`; Rust from the
harness's pinned toolchain; medians of 5 runs:

| µs / 60 ms frame | C++ | Rust | C++ / Rust |
|---|---:|---:|---:|
| encode | 457.9 | 479.2 | 0.96 |
| decode | 29.5 | 31.2 | 0.95 |

Encode is 0.8% of one core in real time, decode 0.05%. No stage-level
optimisation was needed to meet the target (C++ ≤ Rust), so none was done:
every loop keeps the Rust evaluation order and nothing is reassociated.
Steady-state encode and decode allocate nothing (`Mlow.SteadyStateAllocatesNothing`).
aarch64 is not measured (no hardware in this run).
