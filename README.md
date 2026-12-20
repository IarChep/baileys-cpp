# baileys-cpp

A WhatsApp Web client library in C++23. It is a port of
[Baileys](https://github.com/WhiskeySockets/Baileys) (TypeScript): the same protocol, the same
socket API (`makeWASocket`, the same events and method names), and auth folders that move between
the two in both directions. It adds what Baileys does not have: 1:1 voice and video calls, a
networking stack of its own, and builds for systems where Node does not run.

What works: QR and pairing-code login; sending and receiving every message type to contacts,
groups, broadcast lists and status; media up and down; history and app-state sync; groups,
communities, channels, WhatsApp Business; presence, privacy and profile; proxies; 1:1 calls.
What is deliberately left out is in [Not ported](#not-ported).

- [How it differs from Baileys](#how-it-differs-from-baileys)
- [How it is built](#how-it-is-built)
- [Writing an application](#writing-an-application)
- [Calls](#calls)
- [Porting to a platform](#porting-to-a-platform)
- [Building](#building)
- [Examples](#examples)
- [Testing](#testing)
- [Dependencies](#dependencies)
- [Contributing](#contributing)

## How it differs from Baileys

| | Baileys | baileys-cpp |
|---|---|---|
| Runtime | Node.js | none: one C++ library, `libbaileys-cpp` |
| Async model | Promises; `await sock.groupMetadata(...)` | blocking calls on any thread; events on one worker thread; `sendQuery` / `awaitQuery` where Baileys uses `Promise.all` |
| Events | `sock.ev.on('messages.upsert', ...)` | `sock->ev.on<wa::MessagesUpsert>(...)`, one struct per Baileys event |
| Reconnect | create a new socket | the same: one socket per connection; `waitForClose()` says whether to reconnect |
| Signal | libsignal-node | a C++ port of it, byte-compatible; also checks the signed pre-key signature, which libsignal-node skips |
| Network | `ws`, `fetch`, Node agents | its own WebSocket, HTTP and TLS (mbedTLS); proxies are URLs (HTTP CONNECT, SOCKS4/4a/5/5h); Happy Eyeballs connect; remembered addresses; per-connection timings |
| Auth folder | `useMultiFileAuthState` | the same format; each file written atomically, mode 0600, `fsync`ed |
| Media extras | `sharp`/`jimp`, `ffmpeg`, `link-preview-js` | image thumbnails built in; video thumbnails through a pluggable interface (Media Foundation, GStreamer, `ffmpeg`, your own); link previews through a callback |
| Calls | no (reject only) | 1:1 voice and video calls, MLow and Opus, H.264 |
| Platforms | wherever Node runs | Linux, Android, macOS, Windows (also MinGW, Windows Phone 8.1), Symbian (network backend); your own socket backend for anything else |

Names follow Baileys wherever C++ allows: `sendMessage`, `groupMetadata`, `chatModify`,
`newsletterFollow`, `requestPairingCode`, `downloadMediaMessage`, ... Config fields keep the
names from `SocketConfig` (`browser`, `markOnlineOnConnect`, `getMessage`, `mediaCache`, ...). Code
ported from TypeScript can use Baileys' constant spellings (`S_WHATSAPP_NET`, `DEFAULT_ORIGIN`)
through [src/baileys_compat.h](src/baileys_compat.h).

## How it is built

```
 application ──── sock->sendMessage(...), groupMetadata(...), ...   ev.on<Event>(listener)
                                    │                                       ▲
 socket layers   WASocket → ChatsSocket → GroupsSocket → NewsletterSocket → MessagesSendSocket
 (src/socket)    → MessagesRecvSocket → BusinessSocket → CommunitiesSocket → CallsSocket
                                    │                                       │
 message pipeline (src/utils)   encode, encrypt, upload        decode, decrypt, process, emit
 Signal (src/signal)            sessions, sender keys, LID mapping, key store (src/auth)
 transport                      WABinary (src/binary) → Noise XX (src/noise) → WebSocket/TLS (src/net)
 OS                             src/net/sockets.h: one backend .cpp per platform
```

**Layers.** The socket is built in layers like Baileys' `makeWASocket`, each adding the methods
of one Baileys file (`socket.ts`, `chats.ts`, `groups.ts`, ...); `CallsSocket` adds calls.
`makeWASocket(cfg, auth)` returns the top one, `WASocketFull`, with everything.

**Threads.** Each socket has two threads:

- the I/O thread reads the WebSocket, decrypts Noise frames, decodes nodes and hands replies to
  waiting queries. It never runs your code;
- the worker thread handles stanzas and emits every event, in order. Listeners run there and may
  call blocking methods (`query`, `groupMetadata`, `sendMessage`).

Methods can be called from any thread. Call media runs on one more thread per call.

**State.** Everything that must survive a restart is in the `AuthState`: the creds and a
`SignalKeyStore` (sessions, pre-keys, sender keys, app-state keys, LID mappings). The library
keeps no message store; where it needs an old message (to answer a retry receipt, to decrypt a
poll vote) it asks `Config::getMessage`, as Baileys does.

**Sources.**

```
src/socket/   the socket layers, WebSocket client, queries, USync, GraphQL (mex), version fetch
src/utils/    the message pipeline (Baileys Utils/*): message building, decode/decrypt,
              processMessage, retries, media crypto/upload/download, app-state (LTHash),
              history sync, event buffer, link previews, thumbnails, CacheStore
src/signal/   Signal protocol: X3DH, Double Ratchet, sender keys, LID mapping, repository
src/auth/     creds, key stores, the auth folder, pre-keys, login/registration payloads
src/binary/   WABinary codec, token dictionaries, JIDs
src/noise/    Noise XX handshake and framing
src/net/      TCP, TLS (mbedTLS), HTTP, proxies; sockets.h + one backend per OS
src/crypto/   primitives over mbedTLS; X25519 / XEdDSA
src/voip/     calls: signaling, media loop, SRTP, RTP/RTCP, STUN, DTLS, MLow and Opus
src/sctp/     SCTP and WebRTC data channels, the call relay's transport
src/types/    WAMessage, contacts, groups, event structs
src/wam/      WAM analytics encoding
src/baileys.h the umbrella header: include this
```

A map of the repository for people and agents, with what each part touches and what a change to
it hits, is in [docs/map](docs/map) (start at [AGENTS.md](AGENTS.md)).

## Writing an application

### The smallest program

```cpp
#include "baileys.h"

int main() {
  wa::Config cfg;
  cfg.tlsCaFile = wa::socket::resolveTlsCaFile("");  // the system's CA bundle
  if (auto v = wa::socket::fetchLatestWaWebVersion(cfg.tlsCaFile)) cfg.version = *v;  // else 405
  wa::MultiFileAuthState auth("auth_info");  // Baileys' useMultiFileAuthState folder

  while (true) {  // one socket per connection, as in Baileys
    auto sock = wa::makeWASocket(cfg, auth.state());
    sock->ev.on<wa::CredsUpdate>([&](const wa::CredsUpdate&) { auth.saveCreds(); });
    sock->ev.on<wa::ConnectionUpdate>([](const wa::ConnectionUpdate& u) {
      if (u.qr) showQr(*u.qr);  // yours; scan it in WhatsApp: Settings → Linked devices
    });
    sock->ev.on<wa::MessagesUpsert>([&](const wa::MessagesUpsert& u) {
      if (u.type != "notify") return;  // "append": history and our own copies
      for (const wa::WAMessage& m : u.messages) {
        const proto::Message* c = wa::utils::normalizeMessageContent(m.hasMessage() ? &m.message() : nullptr);
        if (m.key.fromMe || !c || c->conversation() != "ping") continue;
        wa::utils::AnyMessageContent reply;
        reply.text = "pong";
        sock->sendMessage(m.key.remoteJid, reply);
      }
    });
    sock->connect();
    if (sock->waitForClose() != wa::socket::NextAction::Reconnect) return 1;  // logged out, replaced, ...
  }
}
```

[examples/quickstart.cpp](examples/quickstart.cpp) is this program, complete.
[examples/common](examples/common) is the loop the other examples share: pairing codes, backoff,
Ctrl+C, a thread per connection for slow work.

### The connection

- **Login.** With empty creds the socket emits `ConnectionUpdate::qr`: the first lasts 60 s,
  then a new one comes every 20 s. To log in with a phone number instead, call
  `sock->requestPairingCode(phone)` when the first `qr` arrives, and type the code on the phone. After
  pairing, the server restarts the stream (515). That is a normal close: `waitForClose()` returns
  `Reconnect`, and the next socket logs in from the saved creds.
- **Save the creds** on every `CredsUpdate`. Keys are written by the key store as they change.
- **Closing.** `waitForClose()` blocks until the connection ends. It returns `Reconnect` for
  network loss, timeouts and stream restarts, and `Exit` when retrying cannot help: logged out
  (401), banned (403), client version rejected (405), replaced by another session (440).
  `sock->lastDisconnectReason()` has the code. After 401 the creds are dead: delete the auth
  folder and pair again.
- **Version.** WhatsApp rejects old client versions with 405. `fetchLatestWaWebVersion` reads the
  current one from web.whatsapp.com; the bundled default is a fallback.

### Receiving

Messages arrive as `MessagesUpsert`: `type == "notify"` for new ones, `"append"` for history and
copies of what this account sent elsewhere. Unwrap the content with
`utils::normalizeMessageContent` (it removes ephemeral, view-once and document-with-caption
wrappers) and switch on the `proto::Message` field that is set. Updates to existing messages
(edits, deletes, poll votes, receipts, reactions) come as `MessagesUpdate`, `MessageReceiptUpdate`
and `MessagesReaction`. The events and their fields are in [src/types/events.h](src/types/events.h).

Media: `sock->downloadMediaMessage(m)` returns the decrypted bytes; an overload streams them to a
sink, and byte ranges are supported. When the CDN no longer has the file (old chats), the phone is
asked to re-upload it first.

To decrypt poll votes and answer retry receipts for older messages, give the socket a way to find
what you sent: `cfg.getMessage = [&](const wa::WAMessageKey& k) { return myStore.find(k); }`.
Recent messages are kept in memory for retries anyway (`enableRecentMessageCache`).

### Sending

```cpp
wa::utils::AnyMessageContent msg;
msg.text = "hello";
sock->sendMessage("15551234567@s.whatsapp.net", msg);  // a user: <phone>@s.whatsapp.net; a group: <id>@g.us

wa::utils::AnyMessageContent photo;
photo.image = wa::utils::MediaMessageInput{.media = wa::utils::MediaInput::fromFile("cat.jpg"), .caption = "a cat"};
sock->sendMessage(jid, photo);  // fromFile, fromBytes or fromUrl; thumbnail and size are computed

wa::socket::SendMessageOptions opts;
opts.quoted = received;  // a reply
sock->sendMessage(jid, msg, opts);
```

`AnyMessageContent` has one field per kind Baileys accepts: text (mentions, link previews), image,
video, audio, document, sticker, reactions, edits, deletes, pins, polls, events, contacts,
locations, forwards, view-once, disappearing mode. `sendMessage` returns the sent `WAMessage`;
store it if your `getMessage` should find it. Media from a URL is uploaded once per `mediaCache`;
a local file can be too, with `MediaMessageInput::cacheKey` (its path, size and time, say).

Everything else keeps its Baileys name: `groupCreate`, `groupParticipantsUpdate`, `chatModify`,
`sendPresenceUpdate`, `presenceSubscribe`, `onWhatsApp`, `profilePictureUrl`, `updateBlockStatus`,
`newsletterFollow`, `getCatalog`, `communityCreate`, ... Failures throw `wa::WaError` with an HTTP-like
code: 408 timeout, 428 connection lost, or the server's own code.

### Threads and blocking

Listeners run on the worker, one at a time, in protocol order. A listener may block on a query,
but while it does, no other event is delivered. Run long work (downloads, sleeps, several round
trips) on a thread of your own that ends before the socket is destroyed
(`example::background` does that). Independent queries go out together:

```cpp
auto a = sock->sendQuery(iqA);  // sent at once
auto b = sock->sendQuery(iqB);
wa::binary::BinaryNode ra = sock->awaitQuery(a), rb = sock->awaitQuery(b);  // one round trip for both
```

For batches, Baileys' event buffer is there too: `sock->ev.buffer()` / `ev.flush()`, or
`sock->eventBuffer().process(handler)` to get consolidated batches (one `EventBatch` with all
the chats, contacts and messages of a history sync, say).

### Configuration

`wa::Config` is Baileys' `SocketConfig` ([src/config.h](src/config.h)). Beyond Baileys' fields:

```cpp
wa::Config cfg;
cfg.browser = wa::auth::Browsers::macOS("Desktop");  // how the device shows on the phone
cfg.agent = "socks5h://user:pass@proxy.example:1080";  // the WebSocket
cfg.fetchAgent = "http://proxy.example:3128";          // uploads, downloads, link previews
cfg.ipFamily = wa::net::IpFamily::V4;                  // V4, V6 or Any (default)
cfg.tlsCaFile = "/path/ca-bundle.pem";                 // or PEM text; "" probes the usual Linux paths
cfg.logger = [](wa::log::Level level, const std::string& msg) { /* this socket's log */ };
cfg.addressCache = myDiskCache;  // host -> address that answered, kept across starts
cfg.userDevicesCache = myRedisCache;  // any utils::CacheStore: caches are replaceable
cfg.makeSignalRepository = [](auto creds, auto& keys, auto pnToLid) { return std::make_unique<MyRepo>(creds, keys, pnToLid); };
```

- **TLS.** mbedTLS cannot read the OS trust store, so mobile and Windows apps pass a CA bundle in
  `tlsCaFile`. The Noise layer pins WhatsApp's own certificate chain regardless.
- **Proxies.** `ipFamily` applies to the host, the proxy and the target behind `socks5://` /
  `socks4://`; `socks5h://`, `socks4a://` and `http(s)://` leave the lookup to the proxy.
- **Slow links.** A host's addresses are raced Happy Eyeballs style (RFC 8305), the last address
  that answered is dialled before any DNS lookup, and a stalled connect is begun again.
  `sock->connectTimings()` says where a connect's time went (DNS, TCP, TLS, upgrade, Noise, login).
- **Storage.** `MultiFileAuthState` `fsync`s each key file, so an acked message's session update
  survives a power cut; `{.fsync = false}` trades that for speed on slow flash, as Baileys does.
  For a database, implement `auth::SignalKeyStore`; `CacheableKeyStore` puts a memory cache in
  front of any store (Baileys' `makeCacheableSignalKeyStore`).

## Calls

1:1 voice and video calls are part of the socket. They are off by default; then a `<call>` is
handled as in Baileys (`CallUpdate`, `rejectCall`).

```cpp
cfg.calls.enabled = true;
auto sock = wa::makeWASocket(cfg, auth.state());
sock->ev.on<wa::CallUpdate>([&](const wa::CallUpdate& u) {
  for (const auto& c : u.calls) {
    if (c.status != "offer") continue;
    sock->setCallAudio(c.id, wa::wavSource("hello.wav"), wa::wavRecorder("caller.wav"));  // 16 kHz mono
    sock->acceptCall(c.id);  // throws WaError if the caller has hung up meanwhile
  }
});
sock->ev.on<wa::CallStateChanged>([](const wa::CallStateChanged& s) {
  if (s.phase == wa::CallPhase::Ended) { /* s.reason: hangup, rejected, relay_timeout, ... */ }
});
std::string id = sock->offerCall("+15551234567", {.video = false});
sock->terminateCall(id);
```

- **What the library decides:** only the preaccept. Every incoming offer is answered at once with
  `<preaccept>`, as a ringing phone does: the caller sees "Ringing", and media connects as soon as
  you accept. Accepting, rejecting, hanging up and video are yours.
- **Audio** is `AudioSource` / `AudioSink`: 16 kHz mono float PCM in 60 ms frames, called on the
  call's media thread.
  The codec is MLow (Meta's codec, bit-exact with WhatsApp's) when both sides have it, else Opus.
- **Video** is H.264 in Annex B. The library never touches a camera or a codec: give it access
  units with `sendCallVideo(id, au, frameDuration)` from any thread, and get the peer's
  complete pictures through `setCallVideoSink`. `CallKeyframeRequest` asks your encoder for an
  IDR. Upgrades from audio to video are `startCallVideo` / `acceptCallVideo` / `rejectCallVideo`.
- **Errors:** 404 no such live call, 409 not in this phase, 412 calls disabled. When the
  connection drops, every call ends with `connection_closed`.
- **Inside:** signaling on the main connection (call keys Signal-encrypted per device), then per
  call UDP → DTLS 1.2 → SCTP data channel → WhatsApp relay, STUN, E2E-SRTP with WhatsApp's WARP
  tag, RTCP. Not yet: group calls, screen sharing.

[examples/call_bot.cpp](examples/call_bot.cpp) answers and places calls with WAV files and H.264
(a file or a camera through ffmpeg); it has held live calls with phones.

The port follows [purpshell/meowcaller](https://github.com/purpshell/meowcaller) @ `c48c3e2`
(Rajeh Taher; MIT), itself a port of the VoIP stack of
[oxidezap/whatsapp-rust](https://github.com/oxidezap/whatsapp-rust) (João Lucas de Oliveira
Lopes, Carmine Paolino and contributors; MIT), which MLow, codec negotiation and the answer's
shape follow directly; video-slot details come from
[JotaDev66/WaCalls](https://github.com/JotaDev66/WaCalls) (MIT) and the protocol work of the
[WhatsApp Calls Research Group](https://wacrg.org). Their notices are in
[src/voip/LICENSE-THIRD-PARTY](src/voip/LICENSE-THIRD-PARTY); MLow's math notices in
[src/voip/mlow](src/voip/mlow). MLow's tables come from WhatsApp Web's WASM build: as meowcaller's
[DISCLAIMER](https://github.com/purpshell/meowcaller/blob/main/DISCLAIMER.md) says, this is for
research and interoperability with your own accounts.

## Porting to a platform

**Network.** Every OS call for networking (name resolution, TCP and UDP sockets, readiness waits,
the wake pair) goes through [src/net/sockets.h](src/net/sockets.h); nothing else includes a
platform socket header. A backend is one `.cpp`, chosen with `-DBAILEYS_NET_BACKEND`:

| Backend | Platforms |
|---|---|
| `posix` | BSD sockets + `poll()`: Linux, Android, macOS, BSD |
| `win32` | Winsock 2: Windows NT 6.3+, Windows Phone 8.1 |
| `symbian` | ESOCK, no Open C: Symbian 9.x (S60 3rd edition and later). Checked against the SDK for ARMv5T/ARMv6, not yet run on a device; [src/net/sockets_symbian.h](src/net/sockets_symbian.h) picks the access point |
| a path to your `.cpp` | anything else: lwIP, a sandboxed socket API |

The contract is in the header (non-blocking `int` sockets, no `SIGPIPE`, `wakeSignal()` from any
thread). Start from the closer built-in backend and run `tests/test_sockets.cpp` against yours.

**Video thumbnails.** `Config::videoThumbnailer` takes a `utils::VideoThumbnailer`:
Media Foundation on Windows, GStreamer (`-DBAILEYS_WITH_GSTREAMER=ON`), the `ffmpeg` executable,
or your own (Android's `MediaMetadataRetriever`, say). `jpegThumbnailFromPixels` turns a decoded
frame (RGB, RGBA, BGRA, NV12, I420, any stride) into the JPEG. The default tries them in that
order; without one, videos are sent without a thumbnail, as in Baileys.

## Building

You need CMake ≥ 3.25 (3.20 without the presets), a C++23 compiler (GCC 13, Clang 17 or later), Ninja, protobuf
(`libprotobuf-dev protobuf-compiler`) and zlib. Everything else is in `third_party/` as
submodules.

```bash
git clone https://github.com/IarChep/baileys-cpp && cd baileys-cpp
git submodule update --init --recursive --depth 1
cmake --workflow --preset dev        # configure, build and test in build/dev
```

**In your project**, either add the source tree (tests and examples stay off when it is not the
top-level project):

```cmake
add_subdirectory(third_party/baileys-cpp)
target_link_libraries(my_app PRIVATE baileys::baileys-cpp)
```

or build it with `-DBAILEYS_SHARED=ON`, `cmake --install build/release --prefix /opt/baileys`,
and link `-lbaileys-cpp -lprotobuf` with `/opt/baileys/include/baileys-cpp` on the include path.
For static linking use `add_subdirectory`: the archive needs the bundled libraries next to it.

**Presets** ([CMakePresets.json](CMakePresets.json); `cmake --list-presets`), each in
`build/<preset>`:

| Preset | What |
|---|---|
| `dev` | GCC Debug, tests and examples, warnings as errors |
| `clang` | Clang Debug, tests |
| `asan`, `tsan`, `msan` | Clang with ASan + UBSan, TSan, MSan |
| `fuzz` | `asan` and the libFuzzer binaries of [tests/fuzz](tests/fuzz) |
| `coverage` | Clang source-based coverage |
| `release`, `release-reference` | GCC Release, hardened; the second adds the usrsctp and Rust MLow reference tests |
| `aarch64`, `mingw` | cross builds ([cmake/toolchains](cmake/toolchains)) |

```bash
cmake --preset asan && cmake --build --preset asan && ctest --preset asan
cmake --preset dev -B /elsewhere/dev  # one preset somewhere else
```

All builds go under `build/`: presets in `build/<preset>`, [tools/check.sh](tools/check.sh) in
`build/check`. On a small disk, make `build` a symlink to a larger one. A sanitizer build takes a
few GB; the configure stops when less than `BAILEYS_MIN_FREE_GB` (3) is free. Cross builds take
the target's protobuf and zlib from `BAILEYS_SYSROOT`, never from this machine's `/usr`, and run
the tests under `qemu-aarch64` or `wine` when installed.

The configure ends with one line naming what it set up, e.g. `baileys-cpp 0.1.0: linux clang
net:posix san:address san:undefined fuzz opus tests install; Debug; test timeouts x5`. Options,
defaults and the combinations that are refused are in
[cmake/BaileysConfig.cmake](cmake/BaileysConfig.cmake):

| Option | Default | Effect |
|---|---|---|
| `BAILEYS_SHARED` | OFF | a shared library instead of a static one |
| `BAILEYS_INSTALL` | top-level | `cmake --install` rules |
| `BAILEYS_BUILD_TESTS`, `BAILEYS_BUILD_EXAMPLES` | top-level | tests; the programs in `examples/` |
| `BAILEYS_BUILD_BENCH` | OFF | benchmarks ([bench/README.md](bench/README.md)) |
| `BAILEYS_NET_BACKEND` | by platform | `posix`, `win32`, `symbian` or a path to your own `.cpp` |
| `BAILEYS_WITH_OPUS` | ON | Opus: exact voice-note waveforms and durations, Opus calls |
| `BAILEYS_WITH_SODIUM` | OFF | curve math through the system libsodium: 2.5–4× faster curve operations, ~45% more group messages/s |
| `BAILEYS_WITH_GSTREAMER` | OFF | video thumbnails through GStreamer |
| `BAILEYS_WARNINGS`, `BAILEYS_WERROR` | top-level, OFF | strict warnings on our targets; as errors |
| `BAILEYS_SANITIZE` | empty | `address,undefined`, `thread` or `memory`, for the whole build |
| `BAILEYS_FUZZ` | OFF | libFuzzer binaries; coverage on our code only |
| `BAILEYS_TEST_TIMEOUT_SCALE` | by build | multiplier of test timeouts: 1, or 5 with sanitizers |
| `BAILEYS_MIN_FREE_GB` | 3 | free space the build directory needs (0: no check) |

## Examples

Programs built on the library, in `build/<preset>/examples/`. They share a login loop: QR in the
terminal or `--pair PHONE`, `--auth DIR` (default `auth_info/`), `--proxy URL`, `--verbose`,
reconnect with backoff. Each prints its usage with `--help`.

| Example | What it shows |
|---|---|
| `quickstart` | the smallest complete program, library only |
| `demo` | every kind of event printed; `--echo`, `--download`, `--groups` |
| `echo_bot`, `command_bot` | replies; commands (`!poll`, `!react`, `!edit`, `!mention`, ...), poll tallies |
| `send_message` | one-shot sender of any message type |
| `media_downloader`, `old_media` | saving incoming media; media of old chats, re-uploaded by the phone |
| `history_dump` | history sync as JSON Lines, through `eventBuffer().process` |
| `group_manager`, `channels`, `chat_tools` | groups; newsletters; archive, pin, mute, labels, block |
| `presence_watch`, `profile`, `business_catalog` | presence and last seen; profile and privacy; catalog |
| `call_bot` | answering and placing voice and video calls |

```bash
./build/dev/examples/demo --pair 15551234567
./build/dev/examples/send_message 15551234567 image cat.jpg "a cat"
```

## Testing

`ctest` runs unit tests and end-to-end tests against a local fake WhatsApp server that plays the
server's side of the Noise handshake, pairing, login, USync, pre-keys, group metadata and a media
CDN. A C++ peer exchanges real Signal messages with the client through it; one test logs in
through a SOCKS5 proxy, another plugs in its own caches, Signal repository and logger. Only the
pinned root key differs from production.

Compatibility with Baileys is checked against Baileys itself:

- **Vectors** produced by Baileys and libsignal-node (`tests/interop`): message protos for every
  content type are byte-identical, media encryption matches Baileys' `encryptedStream`, and auth
  folders and session records move between the two in both directions.
- **Live:** `test_signal_interop` holds conversations with the JS Signal stack (with Node 22 and
  `npm ci` in `tests/interop`; skipped without them).
- **VoIP:** vectors from meowcaller and whatsapp-rust; MLow is bit-exact with the Rust port; SCTP
  is checked against usrsctp and the ETSI conformance suite.

[tools/check.sh](tools/check.sh) is the gate before a merge. `quick` builds and tests with GCC
(hardened Debug, `-Werror`), Clang ASan + UBSan with the fuzz targets, and Clang TSan, then
fuzzes the targets a branch touches. `full` adds MSan, valgrind, long fuzzing, coverage and a
hardened Release. Fuzz targets, corpora and regressions are in [tests/fuzz](tests/fuzz).

## Dependencies

Vendored as submodules in `third_party/` (versions pinned in [.gitmodules](.gitmodules)):

| Library | Used for | License |
|---|---|---|
| [mbedTLS](https://github.com/Mbed-TLS/mbedtls) 3.6 LTS | AES, SHA, HMAC, HKDF, random numbers; TLS | Apache-2.0 / GPL-2.0+ |
| [Monocypher](https://github.com/LoupVaillant/Monocypher) 4.0 | Curve25519 arithmetic under X25519 and XEdDSA | CC0 / BSD-2-Clause |
| [yyjson](https://github.com/ibireme/yyjson) | `creds.json` and key records | MIT |
| [stb](https://github.com/nothings/stb) | image thumbnails and profile pictures | MIT / Public Domain |
| [Opus](https://github.com/xiph/opus) 1.5 | voice notes, Opus calls (optional) | BSD-3-Clause |
| [QR-Code-generator](https://github.com/nayuki/QR-Code-generator) | the QR in the terminal | MIT |
| [IXWebSocket](https://github.com/machinezone/IXWebSocket), [googletest](https://github.com/google/googletest) | tests only | BSD-3-Clause |

From the system: protobuf (WAProto) and zlib. No OpenSSL, no Rust, no Node. Optional: libsodium,
GStreamer, an `ffmpeg` executable at run time.

## Not ported

Everything in Baileys' public API is ported. What is left is specific to Node:

- `printQRInTerminal` and `mobile`. Baileys itself only warns about the first and rejects the
  second; print `ConnectionUpdate::qr` yourself.
- Node agents and `fetch` options other than `headers`: proxies are URLs (`agent`, `fetchAgent`),
  and `options.headers` is honoured.
- Pino child loggers: `Config::logger` receives a level and a message.

## Contributing

- **Style.** [.clang-format](.clang-format) (Google style, 120 columns) and
  [.clang-tidy](.clang-tidy). Types `PascalCase`, functions and variables `camelCase`, private
  members end in `_`, constants `kCamelCase`, macros only `BAILEYS_*`, no `ALL_CAPS` names
  (Windows headers define `DELETE`, `ERROR`, `IN`). Resource owners are non-copyable, results
  that must not be dropped are `[[nodiscard]]`, intended unsigned wrap-around is spelled
  `wa::utils::wrappingAdd/Sub/Mul`.
- **Done** means it builds with `-Werror` and `ctest` passes; a branch is merged after
  `tools/check.sh quick` passes.
- **Porting a Baileys change:** keep Baileys' names and order; vectors from Baileys go to
  `tests/interop`.
- Do not edit `third_party/`: bump the submodule and update `.gitmodules`.
