# baileys-cpp

A C++20 port of the connection and login layer of
[Baileys](https://github.com/WhiskeySockets/Baileys), the TypeScript WhatsApp Web
library.

**Status: Milestone 1 is done.** The port connects, completes the Noise
handshake, shows a QR code, pairs with the phone, saves the creds, and logs in
again from disk. See
[the M1 design spec](docs/superpowers/specs/2026-07-20-baileys-cpp-m1-qr-pairing-design.md).
Messaging, Signal sessions, and pre-key upload are left for later milestones.

## Prerequisites

- CMake ≥ 3.20, a C++20 compiler (GCC 13 / Clang 17+), Ninja (optional)
- OpenSSL, zlib, Protobuf (`libprotobuf-dev protobuf-compiler`; abseil is
  picked up automatically when the protobuf version needs it)
- **Rust toolchain (`cargo`) and libclang**, needed to build the official
  [libsignal](https://github.com/signalapp/libsignal) FFI (git submodule, pinned
  in `third_party/libsignal`). The first build takes 10–20 minutes.

CMake's FetchContent downloads IXWebSocket, nlohmann/json and GoogleTest.

```bash
git submodule update --init third_party/libsignal
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build
```

If you are offline, or GitHub archive downloads are blocked, clone the
FetchContent dependencies yourself and pass them in with
`-DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=… -DFETCHCONTENT_SOURCE_DIR_JSON=… -DFETCHCONTENT_SOURCE_DIR_IXWEBSOCKET=…`.

## Running

```bash
WA_INTEGRATION=1 ./build/baileys_cpp [creds.json]
```

1. On startup the app fetches the current WA Web version from
   `web.whatsapp.com/sw.js`. If that fails, it uses the bundled
   `kDefaultWaVersion`.
2. With no `creds.json`, the app prints a QR code. Scan it in WhatsApp under
   **Settings → Linked Devices**. After the scan the app prints
   `pairing configured` and saves `creds.json` with permissions 0600.
3. The server then restarts the stream (515). The app reconnects, logs in, and
   prints `connection open`.
4. On later runs the app logs in from `creds.json` without a QR code.

Exit conditions:

- `logged out` (401): delete `creds.json` and pair again.
- `405`: WhatsApp rejected the client version.
- Any other disconnect: the app reconnects with backoff.

## Tests

| Suite | What it covers |
|---|---|
| `cipher`, `curve` | OpenSSL KATs (SHA-256, HKDF RFC 5869, AES-GCM) and libsignal XEdDSA/ECDH |
| `proto` | WAProto compiles and round-trips |
| `jid`, `binary` | WABinary codec: tokens, nibble/hex packing, AD_JID domains (lid/hosted), zlib-compressed frames |
| `noise` | Framing, intro header, split-frame reassembly |
| `creds` | `initAuthCreds` shape, save/load round-trip, 0600 permissions |
| `validate` | QR string format, registration and login `ClientPayload` |
| `e2e` | **Whole M1 flow against a local fake WA server** (see below) |

`tests/test_e2e.cpp` runs a local WebSocket server that plays the server side
of `Noise_XX_25519_AESGCM_SHA256` with a test certificate chain. It sends
`pair-device`, reads the QR string the way a phone would, and signs a
`pair-success` (ADV identity HMAC and account signature). It then checks the
client's device signature, sends `stream:error 515`, and serves the relogin up
to `success`. It also checks that a bad HMAC is fatal and nothing gets saved,
that `failure 401` stops reconnecting, and that a wrong certificate root is
rejected. Only the pinned root key differs from production: the test sets it
through `Config::noiseCertRootKey`.

## Layout

```
src/crypto/   OpenSSL primitives + libsignal FFI wrapper (curve25519, XEdDSA)
src/binary/   WABinary node codec, token dictionaries, JIDs
src/noise/    Noise XX handshake + transport framing
src/auth/     AuthCreds, creds.json persistence, registration/login/pairing
src/socket/   IXWebSocket client, WASocket orchestration, WA version fetch
src/main.cpp  Example app (terminal QR, reconnect loop)
```
