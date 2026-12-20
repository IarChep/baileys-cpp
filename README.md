# baileys-cpp

A C++23 port of [Baileys](https://github.com/WhiskeySockets/Baileys), the
TypeScript WhatsApp Web library: the same socket API (`makeWASocket()`), the
same events, and a Baileys-compatible auth folder.

**Status: every milestone of
[the roadmap](docs/superpowers/plans/2026-09-24-baileys-cpp-roadmap.md) is
done.** It logs in with a QR code or a pairing code, sends and receives
messages and media, syncs history and app state, and covers groups,
communities, channels and WhatsApp Business, through proxies if you want.
What is deliberately left out is listed [at the end of this file](#not-ported).

**The Signal protocol is implemented in C++** (`src/signal/`). It ports
libsignal-node, the implementation Baileys uses: X3DH sessions, the Double
Ratchet and Baileys' sender-key group cipher.

**Messaging works (M2c, M2d).** Incoming 1:1, group, broadcast and
newsletter messages are decrypted and emitted as `MessagesUpsert`, with
delivery receipts, retry receipts for messages that fail to decrypt,
receipts/acks, notifications (pre-key refill, identity changes, device lists,
group changes, pictures, blocklist, privacy tokens, newsletters) and calls.
`sendMessage` sends text (mentions, quotes, link previews you supply),
reactions, deletes, edits, pins, polls, events, contacts, locations, forwards,
view-once, disappearing-mode changes and more to contacts, groups and status,
with device fan-out, sender keys, tc-tokens and resends on retry receipts.

**Media works (M3).** Photos, videos, round videos, voice notes/audio,
documents and stickers are encrypted (streaming AES-CBC + HMAC, byte-identical
to Baileys), uploaded to the `media_conn` hosts and sent; incoming media is
downloaded and decrypted (MAC checked, byte ranges supported), and expired
media is re-requested from the phone automatically. Like Baileys, image
thumbnails and sizes, audio durations and voice-note waveforms are computed
when you do not pass them. Video thumbnails come from a pluggable
`utils::VideoThumbnailer` (see [Video thumbnails](#video-thumbnails)).

**Chats work (M4).** History sync (`MessagingHistorySet`, inline bootstrap
payloads and downloaded blobs, LID mappings, tc-tokens), app-state sync
(LTHash, snapshots, patches, MAC checks, collections parked until their key
arrives) and chat modifications via `chatModify`/`appPatch`: archive, mute,
pin, mark read, clear, delete, star, contacts, labels, quick replies, push
name, link previews. Also presence (`sendPresenceUpdate`, `presenceSubscribe`,
`PresenceUpdate`), privacy settings, profile picture/status/name, blocklist,
business profiles, call links, AB props and dirty bits.

**Groups and communities work (M5).** Create, leave, rename, describe,
add/remove/promote/demote members, join requests, invite links and v4 invites,
settings (announcement, locked, add mode, join approval, disappearing
messages), `groupFetchAllParticipating` (also on `dirty` groups); communities
with linked groups (`communityCreate`, `communityCreateGroup`,
`communityLinkGroup`, `communityFetchLinkedGroups`, ...).

**Channels work (M6).** `newsletterCreate`, metadata by jid or invite,
follow/unfollow, mute, name/description/picture updates, reactions, fetching
messages, live updates, admins, owner change and delete, over WhatsApp's
GraphQL (`executeWMexQuery`, `w:mex`), which also backs
`fetchAccountReachoutTimelock` and `fetchNewChatMessageCap`.

**Business, pairing codes and the rest (M7).** Catalog, collections, orders,
product create/update/delete, business profile and cover photo; pairing-code
login (`requestPairingCode`); link previews (`getUrlInfo`, off by default like
Baileys without link-preview-js); image thumbnails, profile pictures, audio
durations and voice-note waveforms; Baileys' event buffer (`ev.buffer()` /
`ev.flush()`, `eventBuffer().process()`); WAM analytics (`encodeWAM`,
`sendWAMBuffer`); `mediaCache`, `CacheableKeyStore`
(makeCacheableSignalKeyStore), `Browsers`, and the poll / event / receipt /
reaction helpers of `Utils/messages.ts`.

**Networking and pluggable parts.** The WebSocket and HTTP clients are
built on mbedTLS (`src/net/`) and go through proxies like Baileys' `agent` /
`fetchAgent`: HTTP CONNECT (to the proxy in clear or over TLS), SOCKS4/4a and
SOCKS5/5h, with credentials. `options.headers` are added to the WebSocket
handshake and HTTP requests. Compared with the IXWebSocket client it replaced,
it matches or beats it in every benchmark (same latency, several times the
throughput on small messages) and sends what Baileys sends
([bench/README.md](bench/README.md)). Connecting is tuned for slow mobile
links: the addresses of a host are raced Happy Eyeballs style (RFC 8305: the
families alternate, a new attempt every 250 ms, the first to answer wins), the
address that answered last time is dialled before any DNS lookup
(`Config::addressCache`), the CA bundle is parsed once per process, a stalled
WebSocket connect is begun again on a fresh connection, and
`connectTimings()` tells where a connect's time went. The socket's caches
(`msgRetryCounterCache`, `userDevicesCache`, `callOfferCache`,
`placeholderResendCache`, `addressCache`, as `utils::CacheStore`), its Signal
layer (`makeSignalRepository`) and its logger (`Config::logger`) can be
replaced.

## Dependencies

No Rust and no OpenSSL. The stack is chosen to stay small for mobile builds.
Third-party code lives in `third_party/` as **git submodules**, pinned in
[`.gitmodules`](.gitmodules) and wired up by
[`third_party/CMakeLists.txt`](third_party/CMakeLists.txt):

| Submodule | Version | Used for | License |
|---|---|---|---|
| `third_party/mbedtls` ([Mbed-TLS/mbedtls](https://github.com/Mbed-TLS/mbedtls)) | 3.6.7 LTS | AES-GCM/CBC, SHA-256/512, HMAC, HKDF, MD5, CSPRNG, and TLS for the WebSocket and HTTP clients | Apache-2.0 / GPL-2.0+ |
| `third_party/IXWebSocket` ([machinezone/IXWebSocket](https://github.com/machinezone/IXWebSocket)) | v11.4.5 | tests only: the fake WA server's WebSocket/HTTP servers | BSD-3-Clause |
| `third_party/yyjson` ([ibireme/yyjson](https://github.com/ibireme/yyjson)) | 0.13.0 | `creds.json`, Signal session and sender-key records | MIT |
| `third_party/monocypher` ([LoupVaillant/Monocypher](https://github.com/LoupVaillant/Monocypher)) | 4.0.3 | Curve25519 field/group arithmetic under our X25519 + XEdDSA | CC0 / BSD-2-Clause |
| `third_party/qrcodegen` ([nayuki/QR-Code-generator](https://github.com/nayuki/QR-Code-generator)) | master `3c6d0b3` | terminal QR | MIT |
| `third_party/stb` ([nothings/stb](https://github.com/nothings/stb)) | master `2c980bb` | image thumbnails, profile pictures (decode, resize, JPEG) | MIT / Public Domain |
| `third_party/opus` ([xiph/opus](https://github.com/xiph/opus)) | v1.5.2 | voice-note waveforms (Ogg/Opus decoding); `-DBAILEYS_WITH_OPUS=OFF` drops it | BSD-3-Clause |
| `third_party/googletest` ([google/googletest](https://github.com/google/googletest)) | v1.15.2 | tests only | BSD-3-Clause |

Protobuf (WAProto) and zlib (compressed stanzas, gzip responses) come from
the system. mbedTLS is built with `MBEDTLS_THREADING_C`
([`third_party/mbedtls_user_config.h`](third_party/mbedtls_user_config.h)):
TLS sessions run on several threads at once. Video thumbnails use the
platform's decoders (Media Foundation, GStreamer) or an `ffmpeg` executable at
run time when there is one; none of them is required. libsodium is an
optional, faster backend for the curve math (`BAILEYS_WITH_SODIUM`).

## Building

Prerequisites: CMake ≥ 3.20, a C++23 compiler (GCC 13 / Clang 17+), Ninja
(optional), `libprotobuf-dev protobuf-compiler`, zlib. abseil is picked up
automatically when your protobuf version needs it.

```bash
git clone https://github.com/IarChep/BaileysCPP && cd BaileysCPP
# --recursive: mbedtls has a nested submodule; --depth 1: ~16 MB instead of ~250 MB
git submodule update --init --recursive --depth 1

cmake --workflow --preset dev        # configure, build and test in build/dev
```

The build produces one library, `libbaileys-cpp` (CMake target
`baileys::baileys-cpp`), plus the programs in `examples/` and the tests.

**Presets.** The usual configurations are in [`CMakePresets.json`](CMakePresets.json)
(`cmake --list-presets`); each builds in `build/<preset>`:

| Preset | What |
|---|---|
| `dev` | GCC Debug, tests + examples, warnings as errors |
| `clang` | Clang Debug, tests |
| `asan`, `tsan`, `msan` | Clang with ASan + UBSan, TSan, MSan (`MSAN_LIBCXX_DIR` in the environment for the full MSan set) |
| `fuzz` | `asan` + the libFuzzer binaries of `tests/fuzz` |
| `coverage` | Clang source-based coverage |
| `release`, `release-reference` | GCC Release (hardened); the second adds the usrsctp and Rust MLow reference tests |
| `aarch64`, `mingw` | cross builds ([`cmake/toolchains/`](cmake/toolchains)) |

```bash
cmake --preset asan && cmake --build --preset asan && ctest --preset asan
cmake --preset dev -B /elsewhere/dev  # another directory for one preset
```

**Where builds go.** Everything lands under `build/`: the presets in `build/<preset>`,
[`tools/check.sh`](tools/check.sh) in `build/check`. If the source disk is small, make `build`
a symlink to a larger one and all of them follow. A sanitizer build is a few GB; the configure
stops when the build directory has less than `BAILEYS_MIN_FREE_GB` (3) free, instead of the
build failing halfway in the linker. In-source builds are refused.

**Cross builds** take the target's protobuf and zlib from a sysroot, never from this machine's
`/usr`: set `BAILEYS_SYSROOT` (environment or cache; default `/usr/<triple>`). `protoc` runs on
this machine and must match the sysroot's libprotobuf. Tests run under `qemu-aarch64` or `wine`
when installed; the MLow table generator is then built for this machine on its own.

The configure ends with one line naming what it set up, e.g.
`baileys-cpp 0.1.0: linux clang net:posix san:address san:undefined fuzz opus tests install; Debug; test timeouts x5`.
The options, their defaults and how they may combine are in
[`cmake/BaileysConfig.cmake`](cmake/BaileysConfig.cmake); a combination that cannot work
stops the configure with the reason.

| Option | Default | Effect |
|---|---|---|
| `BAILEYS_BUILD_TESTS` | ON when top-level | unit + E2E tests (needs googletest and IXWebSocket) |
| `BAILEYS_BUILD_EXAMPLES` | ON when top-level | the programs in `examples/` |
| `BAILEYS_WITH_GSTREAMER` | OFF | video thumbnails through GStreamer (`pkg-config`: gstreamer-1.0, -app, -video) |
| `BAILEYS_SHARED` | OFF | build `libbaileys-cpp.so` instead of a static archive |
| `BAILEYS_WITH_OPUS` | ON | Opus decoding for exact voice-note duration/waveform |
| `BAILEYS_WITH_SODIUM` | OFF | Curve25519 math (X25519, XEdDSA) through the system libsodium ≥ 1.0.18 instead of Monocypher: 2.5–4× faster curve operations, ~45% more group messages/s and 1.7× faster new sessions on 64-bit CPUs ([bench](bench/README.md#library-under-load)) |
| `BAILEYS_NET_BACKEND` | by platform | socket backend: `posix`, `win32`, `symbian`, or the path of your own `.cpp` ([Socket backends](#socket-backends)) |
| `BAILEYS_INSTALL` | ON when top-level | `cmake --install` rules (library + headers) |
| `BAILEYS_BUILD_BENCH` | OFF | networking benchmarks against IXWebSocket ([bench/README.md](bench/README.md)) |
| `BAILEYS_WARNINGS` | ON when top-level | `-Wall -Wextra -Wpedantic -Wshadow -Wold-style-cast ...` (`/W4` on MSVC) for our targets |
| `BAILEYS_WERROR` | OFF | treat those warnings as errors |
| `BAILEYS_SANITIZE` | empty | `address,undefined`, `thread` or `memory` for the whole build (the presets set it) |
| `BAILEYS_FUZZ` | OFF | libFuzzer binaries; coverage instrumentation on our code only, never `third_party/` |
| `BAILEYS_TEST_TIMEOUT_SCALE` | 0 (by build) | multiplier of ctest timeouts and of the long waits in tests (`tests/test_timing.h`): 1, or 5 with sanitizers |
| `BAILEYS_MIN_FREE_GB` | 3 | free space the build directory needs (0: no check) |

Tests and examples build by default when baileys-cpp is the top-level project. To
bump a dependency, check out the new tag inside its submodule, then commit the
submodule pointer and update the version in `.gitmodules` and the table above.

**TLS trust anchors.** mbedTLS cannot read the OS trust store. `Config::tlsCaFile` takes a PEM file path or PEM
text. When it is empty, the usual Linux bundle paths are probed (for example
`/etc/ssl/certs/ca-certificates.crt`). Mobile apps should pass their own
bundle. `"NONE"` turns TLS verification off. The Noise layer still pins
WhatsApp's certificate chain either way.

## Examples

The library has no executable of its own; `examples/` holds small programs
built on it (`build/examples/<name>`). All of them share the same login flow
(`examples/common/`): QR code in the terminal or `--pair PHONE` for a pairing
code, `--auth DIR` for the auth folder (default `auth_info/`), `--proxy URL`
for a proxy (`socks5h://…`, `http://…`), `--verbose` for protocol logs,
reconnect with backoff, Ctrl+C to quit.

| Example | What it shows |
|---|---|
| `quickstart` | The smallest complete program, library only (no helpers): QR login, prints messages, answers `ping` with `pong` |
| `demo` | Prints messages, calls, history sync, chat and presence events; `--echo`, `--download`, `--groups` |
| `echo_bot` | Marks each message read and replies with a copy of it (any type) |
| `command_bot` | `!ping !react !poll !location !contact !typing !edit !delete !mention !time !group`; tallies poll votes |
| `send_message` | One-shot sender: `text image video voice audio document sticker location poll link`, exits after the server ack |
| `media_downloader` | Streams every incoming photo/video/voice/document/sticker to `OUT/<chat>/<id>.<ext>` |
| `old_media` | Media of old chats (history sync, a `history_dump` archive, or `--older N` on-demand history): expired links are re-uploaded by the phone, then saved to `OUT/<chat>/<id>.<ext>`; resumable |
| `group_manager` | `list info create add remove promote demote subject description invite revoke join announce open lock unlock requests leave` |
| `history_dump` | History sync and later events as JSON Lines (`chats`, `contacts`, `messages`), via batched `ev.process` |
| `presence_watch` | Is the number on WhatsApp, its about text, online / last seen / typing |
| `channels` | Newsletters: `info follow unfollow messages react create` |
| `chat_tools` | App-state chat changes: archive, pin, mute, read/unread, block, labels |
| `business_catalog` | Business profile, catalog and collections; add a product to your own catalog |
| `profile` | Your name, about, picture, privacy settings; another user's picture |
| `call_bot` | Voice and video calls: `answer FILE.wav` picks up, plays the file and records the caller; `dial NUMBER FILE.wav` calls out; `--video FILE.h264\|-` streams H.264 (a file or a camera through ffmpeg) and records the peer's video; `--opus` for standard Opus |

```bash
./build/examples/demo                          # QR code; auth saved in auth_info/
./build/examples/demo --pair 79001234567       # pairing code instead of the QR
./build/examples/echo_bot --auth bot_auth
./build/examples/send_message 79001234567 text "hello from C++"
./build/examples/send_message 79001234567 image cat.jpg "a cat"
./build/examples/group_manager create "C++ fans" 79001234567 79007654321
./build/examples/history_dump dump/
./build/examples/old_media --from dump/messages.jsonl saved/     # media of the archived chats
./build/examples/old_media --from dump/messages.jsonl --chat 79001234567 --older 50  # + 50 older ones
```

Each command-style example prints its usage with `--help`. Set
`WA_LOG_LEVEL=debug` (or `trace`) for protocol-level logs.

1. On startup the examples fetch the current WA Web version from
   `web.whatsapp.com/sw.js`. If that fails, they use the bundled
   `kDefaultWaVersion`.
2. With an empty auth folder, a QR code is printed. Scan it in WhatsApp
   under **Settings → Linked Devices**. After the scan the log shows
   `pairing configured`.
3. The server then restarts the stream (515). The example reconnects, logs in,
   uploads its pre-keys, and prints `connection open`.
4. On later runs it logs in from the auth folder without a QR code.

**The auth folder is Baileys' `useMultiFileAuthState` format.** It holds
`creds.json` plus one file per key (`pre-key-1.json`, `session-….json`, …),
and every file is written atomically with mode 0600. A folder created by
Baileys works here, and one created here works in Baileys. Both directions are
covered by the tests. Each key file is also `fsync`ed before it replaces the
old one, so an acked message's session update survives a power cut. That is
one sync per incoming message, which costs milliseconds on SD cards and eMMC;
`MultiFileAuthState(folder, {.fsync = false})` skips it as Baileys does
(`creds.json` is always synced).

Exit conditions:

- `logged out` (401): delete the auth folder and pair again.
- `405`: WhatsApp rejected the client version.
- Any other disconnect: the examples reconnect with backoff.

### Using the library

From another CMake project, either vendor the repository:

```cmake
add_subdirectory(third_party/BaileysCPP)   # tests/examples are off when not top-level
target_link_libraries(my_app PRIVATE baileys::baileys-cpp)
```

or build it shared and install it (`-DBAILEYS_SHARED=ON`, then
`cmake --install build --prefix /opt/baileys`) and compile against
`/opt/baileys/include/baileys-cpp` with `-lbaileys-cpp -lprotobuf`. The static
archive needs the bundled mbedTLS/monocypher/stb libraries next to it,
so for static linking use `add_subdirectory`. `#include "baileys.h"` pulls in
the whole public API.

```cpp
#include "baileys.h"

wa::auth::MultiFileAuthState auth("auth_info");
auto sock = wa::socket::makeWASocket(wa::auth::Config{}, auth.state());
sock->ev.on<wa::socket::CredsUpdate>([&](auto&) { auth.saveCreds(); });
sock->ev.on<wa::socket::ConnectionUpdate>([](const wa::socket::ConnectionUpdate& u) { /* qr, open, close */ });
sock->ev.on<wa::MessagesUpsert>([](const wa::MessagesUpsert& u) { /* u.messages, u.type */ });
sock->connect();
// once open:
wa::utils::AnyMessageContent msg;
msg.text = "hello from C++";
sock->sendMessage("15551234567@s.whatsapp.net", msg);
// media: a file, bytes or a URL
wa::utils::AnyMessageContent photo;
photo.image = wa::utils::MediaMessageInput{.media = wa::utils::MediaInput::fromFile("cat.jpg"), .caption = "cat"};
sock->sendMessage("15551234567@s.whatsapp.net", photo);
// in a MessagesUpsert listener: bytes of a received photo/video/document;
// media the CDN no longer has (old chats) is re-uploaded by the phone first
// wa::Bytes data = sock->downloadMediaMessage(message);
// groups, chats, channels, business: the Baileys calls, same names
auto meta = sock->groupMetadata("120363000000000000@g.us");
wa::utils::ChatModification archive;
archive.archive = true;
sock->chatModify(archive, "15551234567@s.whatsapp.net");
sock->waitForClose();  // then create a new socket to reconnect (as with makeWASocket)
```

The socket is built in layers like Baileys' `makeWASocket`: `WASocket`
(connection) → `ChatsSocket` → `GroupsSocket` → `NewsletterSocket` →
`MessagesSendSocket` → `MessagesRecvSocket` → `BusinessSocket` →
`CommunitiesSocket`. Options are `wa::auth::Config` (Baileys' SocketConfig:
`browser` presets in `wa::auth::Browsers`, `markOnlineOnConnect`,
`shouldSyncHistoryMessage`, `getMessage`, `linkPreviews`, `mediaCache`, ...).
Events are the structs in `src/types/events.h` (`MessagesUpsert`,
`MessagesUpdate`, `MessageReceiptUpdate`, `MessagesReaction`, `ContactsUpdate`,
`ChatsUpdate`, `GroupsUpdate`, `GroupParticipantsUpdate`, `CallUpdate`, ...),
one per Baileys event name.

Listeners run on the socket's worker thread. They may call `sock.query(...)`
and other blocking methods. Queries that do not depend on each other can go
out together, like Baileys' `Promise.all`, without a thread each:

```cpp
auto a = sock->sendQuery(iqA);  // sent at once
auto b = sock->sendQuery(iqB);
BinaryNode ra = sock->awaitQuery(a), rb = sock->awaitQuery(b);  // one round trip for both
```

Proxies, extra headers, caches, the Signal layer and logging are options too:

```cpp
wa::auth::Config cfg;
cfg.agent = "socks5h://user:pass@proxy.example:1080";  // the WebSocket
cfg.fetchAgent = "http://proxy.example:3128";          // uploads, downloads, link previews
cfg.ipFamily = wa::net::IpFamily::V4;                  // IPv4 only (V6: IPv6 only; Any: both, the default)
cfg.options.headers["X-Trace"] = "1";                  // handshake + every HTTP request
cfg.userDevicesCache = std::make_shared<MyRedisCache<std::vector<wa::JidWithDevice>>>();  // a utils::CacheStore
cfg.makeSignalRepository = [](auto creds, auto& keys, auto pnToLid) {
  return std::make_unique<MySignalRepository>(creds, keys, pnToLid);  // subclass of signal::SignalRepository
};
cfg.logger = [](wa::log::Level level, const std::string& msg) { /* this socket's logs */ };
cfg.addressCache = std::make_shared<MyDiskCache<std::string>>();  // host -> last IP, kept across starts
```

`ipFamily` applies to the WebSocket and every HTTP request, and to every
address the library picks itself: the host, the proxy, and the target behind
`socks5://` / `socks4://`. Where the proxy resolves the name (`socks5h://`,
`socks4a://`, `http(s)://`), the proxy picks the address; `socks4://` cannot
carry IPv6 and is refused under `V6`. Call media (VoIP relays) is not affected.

After "open", `sock->connectTimings()` has the DNS lookup, TCP connect, TLS
handshake, WebSocket upgrade, Noise handshake and login times of the
connection, and how many connect attempts it took. A local file sent as media
can carry `MediaMessageInput::cacheKey` (say its path, size and time): with
`mediaCache` set, sending it again - after a dropped connection - reuses the
upload, as media from a URL already does.

### Video thumbnails

WhatsApp shows a small blurred JPEG of a video until it loads. Baileys makes
it with the `ffmpeg` executable. Here that is one implementation of
`utils::VideoThumbnailer` (`src/utils/video_thumbnail.h`), and
`Config::videoThumbnailer` takes any of them:

| Thumbnailer | Where | Decodes with |
|---|---|---|
| `makeMediaFoundationVideoThumbnailer()` | Windows | the system's Media Foundation decoders (H.264 always; HEVC/VP9/AV1 with the Store extensions); RGB32, or NV12/I420 when there is no converter |
| `makeGStreamerVideoThumbnailer()` | Linux, embedded boards | installed GStreamer plugins: gst-libav, openh264, VA-API, v4l2 hardware decoders; build with `-DBAILEYS_WITH_GSTREAMER=ON` |
| `makeFfmpegVideoThumbnailer(path)` | anywhere | the `ffmpeg` executable, like Baileys |
| `defaultVideoThumbnailer()` | default | the above in that order, the first that works |

`nullptr` turns thumbnails off. Without a thumbnail a video is still sent, as
in Baileys, and `MediaMessageInput::jpegThumbnail` always wins. For another
platform API, implement the interface: it receives the bytes (and the file
path when the video was given as a file). `VideoFile` gives a path for
file-based APIs, and `jpegThumbnailFromPixels` turns a decoded frame (RGB,
RGBA, BGRA, BGRX, NV12, I420, any stride, bottom-up) into the JPEG:

```cpp
struct AndroidThumbnailer : wa::utils::VideoThumbnailer {  // e.g. MediaMetadataRetriever over JNI
  std::optional<wa::Bytes> thumbnail(const wa::utils::VideoSource& video, int width) override {
    wa::utils::VideoFile file(video);
    Bitmap bmp = retrieverFrameAtTime(file.path(), 0);  // your platform call
    return wa::utils::jpegThumbnailFromPixels(
        {.pixels = bmp.data, .width = bmp.w, .height = bmp.h, .stride = bmp.stride,
         .format = wa::utils::RawFrame::Format::RGBA}, width);
  }
};
cfg.videoThumbnailer = wa::utils::makeFallbackVideoThumbnailer(
    {std::make_shared<AndroidThumbnailer>(), wa::utils::defaultVideoThumbnailer()});
```

Known issue: the system's gst-libav 1.24 (Ubuntu 24.04) leaks about 500 bytes
per H.264/MPEG-4 decode inside `avdec_*`, with plain `gst-launch-1.0` too.

### Socket backends

Every OS call the library makes for networking (name resolution, TCP and UDP sockets,
readiness waits, the wake pair that interrupts the WebSocket's wait) goes
through `src/net/sockets.h`. Nothing else in the library includes a platform
socket header. A backend is one `.cpp` file that defines those functions, and
`-DBAILEYS_NET_BACKEND` picks it at configure time:

| Backend | File | Platforms |
|---|---|---|
| `posix` (default off Windows) | `src/net/sockets_posix.cpp` | BSD sockets + `poll()`: Linux, Android, macOS, BSD |
| `win32` (default on Windows) | `src/net/sockets_win32.cpp` | Winsock 2 + `select()`: Windows NT 6.3+ (Windows Phone 8.1 too) |
| `symbian` (default with a Symbian toolchain) | `src/net/sockets_symbian.cpp` | native ESOCK (`RSocketServ`, `RSocket`, `RHostResolver`, `RConnection`), no P.I.P.S./Open C: Symbian OS 9.x EKA2 (S60 3rd edition and later, Symbian^3, Belle) |
| a path | your own `.cpp` | anything else: an RTOS stack (lwIP), a sandboxed or proxied socket API |

The contract is in the header: sockets are small `int`s, non-blocking and
never raising `SIGPIPE`; `poll()` must report a failed non-blocking connect
instead of leaving it to the deadline; `wakeSignal()` may be called from any
thread. The library stays non-blocking, so a backend only has to translate
calls. Start from the closer of the two built-in files and run
`tests/test_sockets.cpp`, the backend's conformance check:

```sh
cmake -B build -DBAILEYS_NET_BACKEND=platform/sockets_lwip.cpp   # relative to the top-level project
```

The file is compiled into `baileys-cpp` itself, so it can include
`"net/sockets.h"` and `"net/net.h"` (for `NetError`, which `resolve()` throws).

**Symbian.** The backend waits on ESOCK's own select ioctl and an `RTimer`,
and gives back any signal that is not its own, so it can be called from a
thread with an active scheduler. `src/net/sockets_symbian.h` picks the network
connection. `useConnection(RConnection&)` joins one the app has started (its
access point setting, a SNAP, Qt's `QNetworkSession`), and
`useAccessPoint(iapId)` starts one without the access point dialog (SDKs with
`commdbconnpref.h`). Without either, ESOCK starts the default connection on
the first remote connect. The app needs the `NetworkServices` capability and
links `esock` and `insock`; with
[symbian-platform](https://github.com/hpnkv/symbian-platform) they come from
its `Symbian::SocketServer` and `Symbian::Internet` targets. The rest of the
library still needs C++ exceptions and `thread_local` from the toolchain, and
symbian-platform 0.3 has neither yet. The backend is checked against that
SDK's headers and import libraries for ARMv5T and ARMv6, but has not run on a
device. `tests/test_sockets.cpp` uses BSD sockets for its peers, so it does
not build there.

## Calls (VoIP)

1:1 voice and video calls are part of the socket, like messages and groups: turn them on
in the config, learn of them through `sock->ev`, act on them with socket methods by call
id. Off by default — then a `<call>` is handled exactly like in Baileys (`CallUpdate`,
`rejectCall`).

```cpp
#include "baileys.h"

cfg.calls.enabled = true;
auto sock = wa::makeWASocket(cfg, auth.state());
sock->ev.on<wa::CallUpdate>([&](const wa::CallUpdate& u) {  // Baileys' 'call' event
  for (const auto& c : u.calls) {
    if (c.status != "offer") continue;
    try {
      sock->setCallAudio(c.id, wa::voip::wavSource("hello.wav"),  // 16 kHz mono 16-bit
                         wa::voip::wavRecorder("caller.wav"));
      sock->acceptCall(c.id);
    } catch (const wa::WaError& e) { std::cerr << e.what() << "\n"; }  // e.g. the caller hung up
  }
});
sock->ev.on<wa::voip::CallStateChanged>([](const wa::voip::CallStateChanged& s) {
  if (s.phase == wa::voip::CallPhase::Ended) { /* s.reason: hangup, rejected, relay_timeout, server:439, ... */ }
});
std::string id = sock->offerCall("+15551234567", {.video = false});  // or a PN JID / LID
sock->terminateCall(id);
```

Every call method throws `wa::WaError` like the rest of the socket: 404 when no live call has that id (unknown
or already ended), 409 when it does not apply in the call's phase (accepting an outgoing
call), 412 when calls are disabled. Events, all on `sock->ev` with the call id:
`CallStateChanged` (Calling, Ringing, Connecting, Active, Ended + reason),
`CallPeerMuted`, `CallVideoState`, `CallKeyframeRequest`; an incoming call is
`CallUpdate` with status `"offer"`. When the connection drops, every live call ends with
reason `connection_closed`.

The one thing the library does on its own is the **preaccept**: every incoming offer is
answered at once with `<preaccept>`, as a phone does when it starts ringing. It tells
the caller our device rings ("Calling" turns into "Ringing"), keeps the offer alive,
starts the relay election early (media connects at once on accept) and announces our
codecs. It does not answer the call: declined calls are preaccepted too. Accepting,
rejecting, hanging up and video are the application's decisions.

- **Signaling** over the existing connection: offer (call key Signal-encrypted per
  peer device), preaccept, accept on the caller's first `mute_v2` (3 s fallback),
  relay latency answers, re-keying when another device answers, terminate/reject,
  typed acks for `<video>`. Only the call's peer, our own devices or the server
  can steer a call.
- **Media**: one thread per call. UDP → DTLS 1.2 (mbedTLS) → SCTP (`src/sctp`) →
  pre-negotiated data channel 0 to a WhatsApp relay; STUN allocate + ping every
  second; 60 ms frames as E2E-SRTP with WhatsApp's WARP tag; SRTCP sender reports.
- **Codec**: MLow (Meta's CELP codec, bit-exact with whatsapp-rust's port of WA Web's
  build) when both sides announce it, else standard Opus;
  `cfg.calls.codecPolicy = AudioCodecPolicy::OpusOnly` forces Opus. Opus
  arriving on an MLow call (WhatsApp Desktop) is detected and decoded as Opus.
- **Video** (1:1): H.264 in and out — the library never touches a camera or a codec.
  `offerCall(target, {.video = true})` places a video call; an incoming one has
  `isVideo` in its `CallUpdate`; `startCallVideo(id)` turns an audio call into video (the
  peer accepts). A `CallVideoState` with `upgradeRequested` is the peer asking:
  `acceptCallVideo(id)` / `rejectCallVideo(id)` — nothing is accepted on its own. Hand
  encoded access units to `sendCallVideo(id, annexB, frameDuration)` from any thread
  (bounded queue, never blocks audio); `CallKeyframeRequest` is when your encoder should
  send an IDR (after a loss at the peer, or when the queue overflowed). Incoming pictures
  reach `setCallVideoSink(id, sink)` as complete Annex B access units with their
  rotation; a picture broken by loss is never handed out, a keyframe is requested
  instead. `annexBRecorder(path)` saves them as a raw `.h264` file
  (`ffmpeg -f h264 -i peer.h264 -c copy peer.mp4`).
  A camera, any OS: `ffmpeg -f v4l2 -i /dev/video0 -pix_fmt yuv420p -c:v libx264 -profile:v
  baseline -tune zerolatency -g 30 -bsf:v h264_mp4toannexb -f h264 - | call_bot answer
  hello.wav --video - --fps 30` (`-f avfoundation` / `-f dshow` elsewhere); cut such a
  stream into access units with `voip::AccessUnitSplitter`.
- Events are emitted on the socket's worker (media ones are moved there too);
  `AudioSource`, `AudioSink` and `VideoSink` are called on the media thread.
- Not yet: group calls, screen sharing, reactions. Status: the whole stack runs against
  in-test relays and a fake server, and `examples/call_bot` held live voice and video
  calls with a phone (2026-11-02).

The port follows [purpshell/meowcaller](https://github.com/purpshell/meowcaller)
@ `c48c3e2` (Rajeh Taher; MIT), itself a port of the VoIP stack of
[oxidezap/whatsapp-rust](https://github.com/oxidezap/whatsapp-rust) (João Lucas de
Oliveira Lopes, Carmine Paolino and contributors; MIT), which MLow, codec
negotiation and the answer's shape follow directly; video-slot details from
[JotaDev66/WaCalls](https://github.com/JotaDev66/WaCalls) (MIT), the protocol work
of the [WhatsApp Calls Research Group](https://wacrg.org). Their notices are in
[`src/voip/LICENSE-THIRD-PARTY`](src/voip/LICENSE-THIRD-PARTY); MLow's math notices
in [`src/voip/mlow/`](src/voip/mlow) (`LICENSE-optimized-routines`, `LICENSE-core-math`).
The SCTP tests use [usrsctp](https://github.com/sctplab/usrsctp) and the
[ETSI SCTP conformance suite](https://github.com/nplab/ETSI-SCTP-Conformance-Testsuite)
as references (not linked into the library). MLow's tables come from WhatsApp Web's
WASM build: as meowcaller's
[DISCLAIMER](https://github.com/purpshell/meowcaller/blob/main/DISCLAIMER.md) says, this
is for research and interoperability with your own accounts.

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
| `messages` | Message pipeline against vectors produced by Baileys (`tests/interop/messages_vectors.json`): `decodeMessageNode`, ack stanzas, poll-vote / event-response decryption, `extractGroupMetadata`, `processMessage` events, `cleanMessage`, protobufjs JSON of stored protos; sending: `generateWAMessageContent` for every content type (byte-identical protos), quotes/ephemeral, forwards, message types, participant hash, reporting tokens; retry manager, caches, tc-tokens |
| `media` | Media keys for every type, encryption byte-identical to Baileys' `encryptedStream`, streamed and ranged decryption, MAC/padding tampering, upload tokens, media re-upload request/notification vectors, media message building (documents, voice notes, round videos, newsletter uploads) |
| `e2e` | **Whole login flow, message reception, sending and media against a local fake WA server** (see below) |
| `net` | URL parsing; the HTTP client (lengths, chunked, gzip, redirects, streaming, timeouts); TLS verification (CA, host name, `NONE`); HTTP and WebSocket through HTTP CONNECT, HTTPS CONNECT (TLS in TLS), SOCKS4a and SOCKS5 proxies with and without credentials; WebSocket echo against IXWebSocket's server, close codes, cancellation |
| `signal` | Signal port against vectors from the JS reference (`tests/interop/vectors.json`) plus C++↔C++ sessions and groups |
| `signal_interop` | **Live conversation with the JS reference stack** (skipped without Node) |

`tests/test_e2e.cpp` runs a local WebSocket server that plays the server side
of `Noise_XX_25519_AESGCM_SHA256` with a test certificate chain. It sends
`pair-device`, reads the QR string the way a phone would, and signs a
`pair-success` (ADV identity HMAC and account signature). It then checks the
client's device signature, sends `stream:error 515`, and serves the relogin up
to `success`, then answers the post-login pre-key count, the 812-key upload,
`passive/active` and `digest`. A C++ "peer" then encrypts messages to the
uploaded pre-key bundle: the client decrypts a pkmsg and a group skmsg (with
its sender-key distribution), sends delivery receipts, answers an
undecryptable message with a retry receipt and a NACK, and handles a delivery
receipt, a pre-key-low notification (uploads 5 more), a group subject change,
a call offer and an error ack. For sending, the server answers USync (devices +
LIDs), pre-key bundle fetches and group metadata; the peer decrypts a text,
a delete, a poll, a group message (sender-key distribution + skmsg, then skmsg
only), and the resend triggered by its retry receipt. For media, a local HTTP
CDN takes uploads (auth + token checked) and serves downloads with byte
ranges: an image and a document are sent, decrypted by the peer, downloaded,
and after the CDN "expires" the image (404, or the 403 old links get once
their `oe` has passed) the socket asks the phone to re-upload it and downloads
it from the new path; a 403 on a live link and the phone's NOT_FOUND come back
as errors. One test logs in through a SOCKS5 proxy
(`agent`) and moves media through an HTTP CONNECT proxy (`fetchAgent`);
another plugs in its own caches, Signal repository and logger. It also checks that a bad HMAC is fatal and nothing gets saved,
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
node gen_messages.mjs > messages_vectors.json
```

## Layout

```
src/crypto/   mbedTLS primitives + X25519/XEdDSA (curve25519-js compatible)
src/signal/   Signal protocol: sessions (X3DH, Double Ratchet), group sender keys,
              LID mapping store, JID-level repository (Signal/libsignal.ts)
src/json.*    thin yyjson wrapper
src/binary/   WABinary node codec, token dictionaries, JIDs
src/noise/    Noise XX handshake + transport framing
src/net/      TCP, proxies (HTTP CONNECT, SOCKS4/5), TLS client sessions (mbedTLS);
              sockets.h + sockets_<backend>.cpp: the OS socket calls (POSIX, Winsock, Symbian ESOCK)
src/auth/     creds (Baileys creds.json), key store + auth folder, pre-keys, registration/login/pairing
src/socket/   WebSocket client, WASocket (worker thread, query(), events, timers), USync,
              WA version fetch, mex (GraphQL); socket layers: chats, groups,
              newsletter, messages_send, messages_recv, business, communities
src/types/    WAMessage/WAMessageKey, contacts, groups, calls, event structs
src/utils/    message pipeline (Baileys Utils/*): decode/decrypt, processMessage,
              retry manager, tc-tokens, group metadata, protobufjs-style JSON,
              media crypto/upload/download, HTTP client, app-state sync (LTHash,
              patches), history sync, event buffer, business, link previews,
              image/video thumbnails, audio duration/waveform, CacheStore
src/wam/      WAM analytics encoding (event table generated from Baileys)
src/voip/     1:1 calls: signaling engine (call.h), media loop, E2E-SRTP/WARP, RTP/RTCP,
              STUN, DTLS, relay link, MLow (mlow/) and Opus codecs, WAV I/O
src/sctp/     SCTP + WebRTC data channels (RFC 9260, 8831/8832), the relay link's transport
src/baileys.h umbrella header of the public API
examples/     programs built on the library (see Examples); common/ holds the
              shared login/reconnect loop
tests/        unit tests, E2E tests against a fake server, Baileys interop vectors
```

## Code style

- **Names.** Types, enums and namespaces used as enums: `PascalCase`. Functions,
  variables, parameters: `camelCase`; private members end in `_`. Constants:
  `kCamelCase` (`kDefaultOrigin`, `kSWhatsAppNet`). `enum class` values:
  `PascalCase` (`ChainType::Sending`); plain-enum constants: `kCamelCase`
  (`DisconnectReason::kConnectionClosed`). Macros only as `BAILEYS_*`. No
  `ALL_CAPS` identifiers, since Windows and POSIX headers define macros like
  `DELETE`, `ERROR` and `IN`.
  Protobuf types keep the generated names (`proto::Message_ImageMessage`).
- **Baileys names.** Code ported from TypeScript can keep Baileys' spelling of
  the public constants (`DEFAULT_ORIGIN`, `S_WHATSAPP_NET`, ...): they are
  aliases in [src/baileys_compat.h](src/baileys_compat.h), included by
  `baileys.h`.
- **Formatting.** [.clang-format](.clang-format) (Google style, 120 columns):
  `clang-format -i $(git ls-files 'src/*.cpp' 'src/*.h' 'tests/*.cpp' 'tests/*.h' 'examples/*.cpp' 'bench/*.cpp')`.
  Data tables sit between `// clang-format off` and `// clang-format on`. The
  bulk reformat is listed in [.git-blame-ignore-revs](.git-blame-ignore-revs):
  `git config blame.ignoreRevsFile .git-blame-ignore-revs`.
- **Static analysis.** [.clang-tidy](.clang-tidy) enables `bugprone-*`,
  `performance-*` and a few `cppcoreguidelines`/`modernize` checks:
  `run-clang-tidy -p build 'src/.*\.cpp$'` (uses the build's
  `compile_commands.json`). `src/` is clean; so is a
  `-DBAILEYS_WERROR=ON` build with GCC and Clang.
- **Runtime checks.** `tools/check.sh quick` builds and tests with GCC
  (hardened Debug: `_GLIBCXX_ASSERTIONS`, pattern-initialised locals,
  `-Werror`), Clang ASan + UBSan (+ integer sanitizers for code written for
  them) with the libFuzzer targets, and Clang TSan, then fuzzes the targets
  the branch touches for 60 s each; `tools/check.sh full` adds MSan,
  valgrind, 30 min per fuzz target, corpus coverage and a hardened Release
  build. The modes are plain CMake options too: `-DBAILEYS_SANITIZE=address,undefined`
  (or `thread`, `memory`), `-DBAILEYS_FUZZ=ON` (Clang). Fuzz targets, corpora
  and regressions: [tests/fuzz/README.md](tests/fuzz/README.md). Intended
  unsigned wrap-around is spelled `wa::utils::wrappingAdd/Sub/Mul`
  ([src/utils/wrapping.h](src/utils/wrapping.h)).
- **Idioms.** Resource owners are non-copyable (rule of five), results that must
  not be dropped are `[[nodiscard]]`, byte views are `std::span<const uint8_t>`,
  number parsing goes through `wa::parseInt`/`parseUint` (`std::from_chars`,
  no exceptions) and cleanup through `wa::ScopeExit`.

## Not ported

Everything in Baileys' public API is ported. What remains is Node-specific:

- `printQRInTerminal` and `mobile`: Baileys itself only warns about the first
  and rejects the second. Print `ConnectionUpdate::qr` yourself (the examples
  do).
- Node agents and `fetch` options beyond `headers`: proxies are URLs
  (`Config::agent`, `Config::fetchAgent`), and `Config::options.headers` is the
  part of `options` that applies here.
- Pino-style child loggers: `Config::logger` receives level + message.
