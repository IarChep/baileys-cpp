# baileys-cpp — Milestone 1: connect → QR → pair → persist

**Date:** 2026-07-20
**Status:** Approved design, ready for implementation plan
**Target platform:** Modern Linux desktop (x86_64), C++20

> **Update (2026-09):** the dependency stack in §2 has been replaced. Rust
> `libsignal` and OpenSSL are gone: crypto and TLS use mbedTLS 3.6, Curve25519
> is our own X25519/XEdDSA code over Monocypher's arithmetic, JSON uses yyjson,
> and the Signal protocol is a C++ port of libsignal-node (`src/signal/`). See
> README.md.

## 1. Goal & scope

Port the base connection/login flow of [Baileys](https://github.com/whiskeysockets/Baileys)
(TS, v7.0.0-rc13) to C++. Milestone 1 finish line:

> Connect to WhatsApp → Noise handshake → render a QR code in the terminal →
> user scans with their phone → `pair-success` → persist auth creds to disk →
> reconnect using the saved login and reach `connection: open`.

This is the hardest vertical slice: it exercises the WebSocket transport, the
Noise XX handshake, protobuf, the WABinary node codec, device registration,
QR pairing, and creds persistence. Everything above it (messaging, chats,
contacts, presence) builds on this and gets its own spec.

### In scope (M1)
- WebSocket transport to `wss://web.whatsapp.com/ws/chat` with WA framing.
- Noise XX handshake (`Noise_XX_25519_AESGCM_SHA256`) incl. server cert-chain verification.
- Protobuf: compile `WAProto/WAProto.proto` (from the Baileys clone) via `protoc`.
- WABinary encode/decode (token dictionaries, JID packing, nibble/hex).
- Device registration node + login node (`ClientPayload`).
- QR pairing: build QR string, render to terminal, rotate refs on timeout.
- `pair-success`: HMAC/signature verification, device-signature, creds update.
- Creds persistence (`creds.json`, key buffers base64-encoded) — analog of `useMultiFileAuthState`.
- Auto-reconnect on `restartRequired (515)`; relogin via saved creds.
- Minimal keepalive ping so the socket stays alive post-login (enough to prove relogin holds open).

### Non-goals (M1) — each becomes its own later spec
- Sending/receiving messages, Signal Double-Ratchet sessions.
- History-sync parsing, chats/contacts lists, app-state sync.
- Presence broadcast/subscription beyond keepalive ping.
- Media, groups, newsletters, business, communities.
- Phone-number pairing-code login (QR only).

## 2. Dependency stack & build

| Need | Library | Notes |
|---|---|---|
| curve25519 keygen / ECDH / **XEdDSA** sign+verify (+ future Double-Ratchet) | **Official Rust `libsignal`** via C FFI (`libsignal-ffi`) | User-chosen. Requires the **Rust toolchain (`cargo`)** in the build to produce `libsignal_ffi.a` + `signal_ffi.h`. C-API is opaque pointers + out-params + `SignalFfiError**`; wrapped in `crypto/curve`. Public keys are 33-byte `0x05‖pub` — matches Baileys `KEY_BUNDLE_TYPE = [5]`. |
| AES-256-GCM, SHA256, HMAC-SHA256, HKDF-SHA256, MD5, CSPRNG | **OpenSSL** | System-provided. |
| Protobuf | **protobuf C++** + `protoc` on `WAProto.proto` | `.proto` source already present in the Baileys clone. May need minor sanitizing of protobufjs-isms. |
| WebSocket + TLS | **IXWebSocket** | Small, CMake/FetchContent, TLS via OpenSSL, callback API. |
| Creds persistence | **nlohmann/json** (header-only) | Base64 key buffers in JSON. |
| Terminal QR | **qrcodegen** (Nayuki, single file) | Do not hand-roll Reed-Solomon. |

**Build:** CMake + FetchContent for IXWebSocket / nlohmann-json / qrcodegen;
`find_package` for OpenSSL and Protobuf; `libsignal` as a git submodule built via
`cargo` (custom CMake target) and linked as a static lib. `protoc` runs at
configure/build time to generate `WAProto.pb.{h,cc}`.

**Build prerequisite (from the libsignal choice):** a working Rust toolchain must
be installed; document it in the project README.

## 3. Constants (from Baileys `src/Defaults`)

- `version = [2, 3000, 1035194821]` (WA client version; md5 of `"2.3000.1035194821"` goes into the registration `buildHash`).
- `NOISE_MODE = "Noise_XX_25519_AESGCM_SHA256\0\0\0\0"` (32 bytes → used directly as initial hash).
- `NOISE_WA_HEADER = [87, 65, 6, 3]` (`"WA"`, 6, `DICT_VERSION=3`).
- `KEY_BUNDLE_TYPE = [5]`.
- `waWebSocketUrl = "wss://web.whatsapp.com/ws/chat"`.
- `S_WHATSAPP_NET = "@s.whatsapp.net"`.
- QR string prefix: `https://wa.me/settings/linked_devices#`.
- WABinary `TAGS`: `LIST_EMPTY=0`, `DICTIONARY_0..3=236..239`, `JID_PAIR=250`, `HEX_8=251`, `BINARY_20=253`, `BINARY_32=254` (full set ported from `WABinary/constants.ts`).

## 4. Architecture / module breakdown

```
baileys-cpp/
  CMakeLists.txt
  third_party/libsignal/        # git submodule; cargo → libsignal_ffi.a + signal_ffi.h
  proto/WAProto.proto           # copied from Baileys, protoc'd
  src/
    crypto/curve.{h,cpp}        # libsignal FFI wrapper: genKeyPair, ecdh, sign, verify, (de)serialize
    crypto/cipher.{h,cpp}       # OpenSSL: aesGcmEncrypt/Decrypt, sha256, hmacSha256, hkdf, md5, randomBytes
    proto/WAProto.pb.{h,cc}     # protoc output (generated)
    binary/constants.h          # TAGS + single/double-byte token dictionaries
    binary/node.h               # BinaryNode
    binary/encode.cpp
    binary/decode.cpp
    binary/jid.{h,cpp}          # jidEncode/jidDecode, S_WHATSAPP_NET
    noise/noise_handler.{h,cpp} # handshake + transport state
    auth/creds.h                # AuthCreds struct
    auth/creds_init.cpp         # initAuthCreds()
    auth/creds_store.cpp        # load/save creds.json
    auth/validate_connection.cpp# registration/login node, configureSuccessfulPairing, buildPairingQRData
    socket/ws_client.{h,cpp}    # IXWebSocket wrapper
    socket/socket.cpp           # orchestration + node dispatch + keepalive
    events.h                    # callback registry (connection.update, creds.update, qr)
    main.cpp                    # example app
  tests/                        # unit tests (no network) + gated integration
```

Each file maps to one Baileys protocol layer — focused units, no speculative
abstractions. `crypto/curve` is the only interface-shaped wrapper and it exists
to isolate the FFI.

### Module responsibilities & interfaces

- **`crypto/curve`** — `KeyPair genKeyPair()`, `bytes ecdh(priv, pub)`,
  `bytes sign(priv, msg)`, `bool verify(pub, msg, sig)`, serialize/deserialize
  helpers. Hides libsignal FFI (opaque handles, error out-params). Handles the
  33-byte `0x05‖pub` prefix convention.
- **`crypto/cipher`** — free functions over OpenSSL: `aesGcmEncrypt(pt,key,iv,aad)`
  (tag suffixed), `aesGcmDecrypt(...)`, `sha256`, `hmacSha256`, `hkdf(data,len,salt,info)`,
  `md5`, `randomBytes(n)`.
- **`binary`** — `BinaryNode { string tag; map<string,string> attrs; content }`
  where content is `monostate | bytes | vector<BinaryNode>`. `encodeBinaryNode(node) → bytes`,
  `decodeBinaryNode(bytes) → BinaryNode`. `jid` provides encode/decode + child accessors
  (`getBinaryNodeChild`, `getBinaryNodeChildren`).
- **`noise/noise_handler`** — mirrors `Utils/noise-handler.ts`:
  init (`hash=SHA256(NOISE_MODE)`, `salt=encKey=decKey=hash`, authenticate header + eph pub),
  `processHandshake(serverHello, noiseKey) → keyEnc`, `encrypt`/`decrypt` (GCM with
  `iv=counter`, hash as AAD until transport), `mixIntoKey` (HKDF-64 split),
  `finishInit()` (transport keys via HKDF of empty), `encodeFrame`/`decodeFrame`
  (3-byte length prefix; intro header once; transport counters in IV bytes 8..11).
- **`auth/creds`** — `AuthCreds` struct (see §6).
- **`auth/validate_connection`** — `generateRegistrationNode`, `generateLoginNode`,
  `configureSuccessfulPairing(stanza, creds) → {reply, credsUpdate}`, `buildPairingQRData`.
- **`socket/ws_client`** — connect to URL (append `?ED=<routingInfo base64url>` when
  present), `send(bytes)`, `onBytes(cb)`, open/close/error callbacks.
- **`socket/socket`** — owns the ephemeral keypair, NoiseHandler, WS; drives
  `validateConnection`; buffers/decodes frames; dispatches nodes by tag/attrs to
  handlers (`pair-device`, `pair-success`, `success`, stream errors); runs keepalive.
- **`events`** — minimal `on(event, cb)` / `emit(event, payload)` for
  `connection.update`, `creds.update`, and QR strings.

## 5. Protocol flow

1. `main`: `loadCreds()` or `initAuthCreds()` → construct socket.
2. Generate ephemeral keypair. Init NoiseHandler. Connect WS
   (`+ ?ED=` when `routingInfo` present).
3. WS open → send framed `HandshakeMessage{ clientHello.ephemeral }`.
4. First (pre-transport) frame → `HandshakeMessage.decode` → `processHandshake`:
   authenticate server ephemeral; `mixIntoKey(ecdh(ephPriv, serverEph))`; decrypt
   server static; `mixIntoKey(ecdh(ephPriv, serverStatic))`; decrypt payload →
   `CertChain`; **verify leaf + intermediate certs** (intermediate against
   `WA_CERT_DETAILS.PUBLIC_KEY`, serial match); `keyEnc = encrypt(noiseKey.public)`;
   `mixIntoKey(ecdh(noisePriv, serverEph))`.
5. Build `ClientPayload`: `generateRegistrationNode` (no `me`) or `generateLoginNode`
   (have `me`). Send framed `HandshakeMessage{ clientFinish{ static: keyEnc,
   payload: encrypt(ClientPayload) } }`. `finishInit()` → transport keys. Start keepalive.
6. Transport up: inbound frames GCM-decrypted → `decodeBinaryNode` → dispatch.
7. `iq type=set` w/ `pair-device` → reply `iq result` → for each `ref` build QR
   string `prefix# + [ref, noiseKeyB64, identityKeyB64, advSecretKeyB64, platformId].join(',')`
   → render to terminal (qrcodegen), rotate on 60s-then-20s timer; refs exhausted → `timedOut`.
8. Scan → `iq pair-success` → `configureSuccessfulPairing`:
   - `ADVSignedDeviceIdentityHMAC.decode`; verify `hmac == hmacSign(details, advSecretKey)`
     (with hosted-account prefix when applicable).
   - `ADVSignedDeviceIdentity.decode(details)`; verify account signature over
     `accountSigPrefix ‖ deviceDetails ‖ signedIdentityKey.public`.
   - Set `deviceSignature = sign(signedIdentityKey.private, devicePrefix ‖ deviceDetails ‖
     signedIdentityKey.public ‖ accountSignatureKey)`.
   - Build `signalIdentity` from `lid` + `accountSignatureKey`.
   - Reply `iq result` with `pair-device-sign/device-identity` (re-encoded account,
     `key-index` attr).
   - Creds update: `me{id,lid,name}`, `account`, `signalIdentities += identity`,
     `platform`, `registered = true`. Persist. Emit `creds.update`.
9. Server requests restart (`515 restartRequired`) → auto-reconnect. Now `me` is
   set → `generateLoginNode` → server `success` → `connection: open`. Relogin proven.

## 6. Persistence — `creds.json`

Mirrors `useMultiFileAuthState`: JSON with base64-encoded key buffers. M1 subset:

- `noiseKey { private, public }`
- `signedIdentityKey { private, public }`
- `signedPreKey { keyId, keyPair{private,public}, signature }`
- `registrationId` (int)
- `advSecretKey` (base64 string, stored as-is)
- `me { id, lid, name }`
- `account` (ADVSignedDeviceIdentity bytes, base64)
- `signalIdentities` (list of `{ identifier, identifierKey }`)
- `registered` (bool)
- `routingInfo` (base64, optional)
- `nextPreKeyId`, `firstUnuploadedPreKeyId` (ints)

The Signal session/prekey store (the `keys` half of Baileys' authState) is out of
scope for M1 — added with the messaging milestone.

## 7. Error handling

Map only the `DisconnectReason` codes M1 needs:
- `loggedOut (401)` — stop, surface.
- `restartRequired (515)` — expected after `pair-success`; auto-reconnect.
- `timedOut (408)` — QR refs exhausted / handshake timeout.
- `connectionClosed (428)` — WS closed.

Hard-fail (do **not** persist creds) on: cert-chain verification failure, pairing
HMAC mismatch, account/device signature verification failure. Surface via
`connection.update { connection: 'close', error }`.

## 8. Testing strategy

Unit (no network):
- **binary round-trip** (highest value — the codec is fiddly): `encode(node) → decode → equal`,
  covering token dictionary hits, JID pairs, nibble/hex packing. Port vectors from
  Baileys `__tests__/binary`.
- **crypto KAT**: AES-256-GCM known-answer; HKDF RFC 5869 vectors; XEdDSA
  `sign → verify` round-trip via libsignal.
- **noise**: on a fixed ServerHello vector, assert derived transport keys / that
  `clientFinish` matches expectation.
- **qr / creds**: exact QR-string format; `initAuthCreds → save → load → deep-equal`.

Integration (gated behind an env flag, not in CI — needs a phone): real connect
that prints a QR and completes pairing.

Ponytail: the load-bearing runnable checks are the binary round-trip and the
crypto KAT.

## 9. Risks / open questions

- **libsignal FFI ergonomics**: the generated C API is verbose; budget time for the
  `crypto/curve` wrapper and for confirming its XEdDSA matches WA's expectations
  (the crypto KAT de-risks this early).
- **`WAProto.proto` sanitizing**: the protobufjs source may use options `protoc`
  rejects; may need light editing. Only the messages M1 touches must compile cleanly
  (`HandshakeMessage`, `ClientPayload`, `CertChain`, `ADV*`, `DeviceProps`).
- **Token dictionaries**: must be ported byte-exact from `constants.ts`; the binary
  round-trip test guards this.
- **Cert pinning values** (`WA_CERT_DETAILS`): port exactly from Baileys `Defaults`.
