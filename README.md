# baileys-cpp

A C++20 port of the connection and login layer of
[Baileys](https://github.com/WhiskeySockets/Baileys), the TypeScript WhatsApp Web
library.

**Status: Milestone 1 is done.** The port connects, completes the Noise
handshake, shows a QR code, pairs with the phone, saves the creds, and logs in
again from disk. See
[the M1 design spec](docs/superpowers/specs/2026-07-20-baileys-cpp-m1-qr-pairing-design.md).

**The Signal protocol is implemented in C++** (`src/signal/`). It ports
libsignal-node, the implementation Baileys uses: X3DH sessions, the Double
Ratchet and Baileys' sender-key group cipher. It is not wired into the socket
yet. Messaging, the key store/repository layer and pre-key upload are left for
the next milestone.

## Dependencies

No Rust and no OpenSSL. The stack is chosen to stay small for mobile builds.
Third-party code lives in `third_party/` as **git submodules**, pinned in
[`.gitmodules`](.gitmodules) and wired up by
[`third_party/CMakeLists.txt`](third_party/CMakeLists.txt):

| Submodule | Version | Used for | License |
|---|---|---|---|
| `third_party/mbedtls` ([Mbed-TLS/mbedtls](https://github.com/Mbed-TLS/mbedtls)) | 3.6.7 LTS | AES-GCM/CBC, SHA-256/512, HMAC, HKDF, MD5, CSPRNG, and TLS for the WebSocket | Apache-2.0 / GPL-2.0+ |
| `third_party/IXWebSocket` ([machinezone/IXWebSocket](https://github.com/machinezone/IXWebSocket)) | v11.4.5 | WebSocket client (TLS via mbedTLS) | BSD-3-Clause |
| `third_party/yyjson` ([ibireme/yyjson](https://github.com/ibireme/yyjson)) | 0.13.0 | `creds.json`, Signal session and sender-key records | MIT |
| `third_party/monocypher` ([LoupVaillant/Monocypher](https://github.com/LoupVaillant/Monocypher)) | 4.0.3 | Curve25519 field/group arithmetic under our X25519 + XEdDSA | CC0 / BSD-2-Clause |
| `third_party/qrcodegen` ([nayuki/QR-Code-generator](https://github.com/nayuki/QR-Code-generator)) | master `3c6d0b3` | terminal QR | MIT |
| `third_party/googletest` ([google/googletest](https://github.com/google/googletest)) | v1.15.2 | tests only | BSD-3-Clause |

Protobuf (WAProto) and zlib (compressed stanzas) come from the system.

## Building

Prerequisites: CMake ≥ 3.20, a C++20 compiler (GCC 13 / Clang 17+), Ninja
(optional), `libprotobuf-dev protobuf-compiler`, zlib. abseil is picked up
automatically when your protobuf version needs it.

```bash
git clone https://github.com/IarChep/BaileysCPP && cd BaileysCPP
# --recursive: mbedtls has a nested submodule; --depth 1: ~16 MB instead of ~250 MB
git submodule update --init --recursive --depth 1

cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build
```

Tests build by default when baileys-cpp is the top-level project. Pass
`-DBAILEYS_BUILD_TESTS=OFF` to skip them (googletest is then not needed). To
bump a dependency, check out the new tag inside its submodule, then commit the
submodule pointer and update the version in `.gitmodules` and the table above.

**TLS trust anchors.** IXWebSocket's mbedTLS backend cannot read the OS trust
store on Linux or Android. `Config::tlsCaFile` takes a PEM file path or PEM
text. When it is empty, the usual Linux bundle paths are probed (for example
`/etc/ssl/certs/ca-certificates.crt`). Mobile apps should pass their own
bundle. `"NONE"` turns TLS verification off. The Noise layer still pins
WhatsApp's certificate chain either way.

## Running

```bash
WA_INTEGRATION=1 ./build/baileys_cpp [auth-folder]   # default: auth_info/
```

1. On startup the app fetches the current WA Web version from
   `web.whatsapp.com/sw.js`. If that fails, it uses the bundled
   `kDefaultWaVersion`.
2. With an empty auth folder, the app prints a QR code. Scan it in WhatsApp
   under **Settings → Linked Devices**. After the scan the app prints
   `pairing configured`.
3. The server then restarts the stream (515). The app reconnects, logs in,
   uploads its pre-keys, and prints `connection open`.
4. On later runs the app logs in from the auth folder without a QR code.

**The auth folder is Baileys' `useMultiFileAuthState` format.** It holds
`creds.json` plus one file per key (`pre-key-1.json`, `session-….json`, …),
and every file is written atomically with mode 0600. A folder created by
Baileys works here, and one created here works in Baileys. Both directions are
covered by the tests.

Exit conditions:

- `logged out` (401): delete the auth folder and pair again.
- `405`: WhatsApp rejected the client version.
- Any other disconnect: the app reconnects with backoff.

### Using the library

```cpp
wa::auth::MultiFileAuthState auth("auth_info");
wa::socket::WASocket sock(wa::auth::Config{}, auth.state());
sock.ev.on<wa::socket::CredsUpdate>([&](auto&) { auth.saveCreds(); });
sock.ev.on<wa::socket::ConnectionUpdate>([](const wa::socket::ConnectionUpdate& u) { /* qr, open, close */ });
sock.connect();
sock.waitForClose();  // then create a new WASocket to reconnect (as with makeWASocket)
```

Listeners run on the socket's worker thread. They may call `sock.query(...)`
and other blocking methods.

## Tests

| Suite | What it covers |
|---|---|
| `cipher`, `curve` | mbedTLS KATs (SHA-256/512, MD5, HMAC RFC 4231, HKDF RFC 5869, AES-GCM, AES-CBC SP 800-38A) and X25519/XEdDSA |
| `proto` | WAProto compiles and round-trips |
| `jid`, `binary` | WABinary codec: tokens, nibble/hex packing, AD_JID domains (lid/hosted), zlib-compressed frames |
| `noise` | Framing, intro header, split-frame reassembly |
| `creds` | `initAuthCreds` shape, save/load round-trip, 0600 permissions |
| `repository` | Signal addresses and sender-key names match Baileys, USync query/result, LID mapping store (including the USync fallback), and the repository end to end: session from a server bundle, pkmsg/msg, sessions under the LID address, identity change (TOFU), group sender keys, PN→LID migration, retry-receipt bundles |
| `auth_state` | Auth folder written by Baileys loads, `creds.json` round-trips to Baileys' exact JSON, M1 format still reads, file key store, transactions, pre-key upload stanza, and Baileys reads a folder written from C++ |
| `validate` | QR string format, registration and login `ClientPayload` |
| `e2e` | **Whole login flow against a local fake WA server** (see below) |
| `signal` | Signal port against vectors from the JS reference (`tests/interop/vectors.json`) plus C++↔C++ sessions and groups |
| `signal_interop` | **Live conversation with the JS reference stack** (skipped without Node) |

`tests/test_e2e.cpp` runs a local WebSocket server that plays the server side
of `Noise_XX_25519_AESGCM_SHA256` with a test certificate chain. It sends
`pair-device`, reads the QR string the way a phone would, and signs a
`pair-success` (ADV identity HMAC and account signature). It then checks the
client's device signature, sends `stream:error 515`, and serves the relogin up
to `success`, then answers the post-login pre-key count, the 812-key upload,
`passive/active` and `digest`. It also checks that a bad HMAC is fatal and nothing gets saved,
that `failure 401` stops reconnecting, and that a wrong certificate root is
rejected. Only the pinned root key differs from production: the test sets it
through `Config::noiseCertRootKey`.

### Signal compatibility

The Signal port is checked against the code Baileys actually runs
(`libsignal@6.0.0` and the group cipher from `baileys@7.0.0-rc14`):

- **Byte-for-byte.** XEdDSA signatures match `curve25519-js`. libsignal-node
  signs deterministically, and so do we. A group message encrypted from a
  sender-key record that Baileys stored is identical to the one Baileys
  produces. Session records serialize to the same JSON as libsignal-node's, so
  records can move between Baileys and baileys-cpp.
- **Live.** `test_signal_interop` starts `tests/interop/peer.mjs` and holds
  conversations in both directions: PreKey messages, ratchet steps,
  out-of-order delivery, sender keys both ways, and records written by one side
  and read by the other.
- **Against the official Rust libsignal.** Before the Rust dependency was
  removed, keys, signatures (both directions) and ECDH were cross-checked over
  300 random rounds with no mismatch.

One deliberate difference: `SessionBuilder::initOutgoing` verifies the
signed-prekey signature, as X3DH requires. libsignal-node skips that check.

Setup and regeneration (Node 22):

```bash
cd tests/interop && npm ci        # enables test_signal_interop
node gen_vectors.mjs > vectors.json
```

## Layout

```
src/crypto/   mbedTLS primitives + X25519/XEdDSA (curve25519-js compatible)
src/signal/   Signal protocol: sessions (X3DH, Double Ratchet), group sender keys,
              LID mapping store, JID-level repository (Signal/libsignal.ts)
src/json.*    thin yyjson wrapper
src/binary/   WABinary node codec, token dictionaries, JIDs
src/noise/    Noise XX handshake + transport framing
src/auth/     creds (Baileys creds.json), key store + auth folder, pre-keys, registration/login/pairing
src/socket/   IXWebSocket client, WASocket (worker thread, query(), events), USync, WA version fetch
src/main.cpp  Example app (terminal QR, reconnect loop)
```
