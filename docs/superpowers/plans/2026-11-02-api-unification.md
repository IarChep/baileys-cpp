# API Unification Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Calls become a layer of the socket driven through `sock.ev` and socket methods keyed by `callId`, and every expected failure in the library travels as `std::expected<T, WaError>` instead of an exception.

**Architecture:** Part A moves the existing `CallEngine` behind a new top socket layer `CallsSocket` (the engine and `Call` become internal; callbacks become events emitted on the socket worker). Part B introduces `wa::Result<T>` and converts the library bottom-up, one module group per task, with a transitional `orThrow()` bridge for not-yet-converted callers that the last task removes.

**Tech Stack:** C++23 (`<expected>`), CMake, GoogleTest, libFuzzer, Clang sanitizers; existing deps only.

**Spec:** `docs/superpowers/specs/2026-11-02-api-unification-design.md`

## Global Constraints

- C++23; no new library dependency.
- ASan/UBSan/TSan clean; every fuzz target still builds and runs; `tools/check.sh quick` green at the end of every task, `tools/check.sh full` at the end of the plan (ask the maintainer before launching full — ~10 h; this machine has 13 GB RAM: always `JOBS=4`).
- Baileys names kept wherever Baileys has the thing (`rejectCall(callId, from)`, `CallUpdate`).
- One way only: no throwing variants next to `expected` ones; examples, README and tests rewritten to the new API.
- Expected error → `wa::Result<T>`; exceptional (broken invariant, `std::bad_alloc`, precondition misuse) → exception. A function returning `Result` is not `noexcept` unless it truly cannot throw.
- Every public function returning `Result` is `[[nodiscard]]`; `-Werror` builds (`-DBAILEYS_WERROR=ON`) stay green.
- `optional` stays where absence is a normal answer; becomes `Result` where `nullopt`/`false` hid a failure.
- Exceptions thrown out of user code (listeners, stores, hooks) are not caught to be converted.
- The propagation macro compiles on GCC, Clang and MSVC: no statement-expressions.
- Calls: `Config::calls.enabled` default `false`; disabled = today's socket behaviour byte for byte (no preaccept, engine never sees a stanza). Enabled = automatic `<preaccept>` on every valid offer (as today), nothing else automatic; no automatic video accept.
- Port headers keep naming their upstream source and commit (meowcaller `c48c3e2`, whatsapp-rust `0d1373a8`).
- Build commands use `build-dev` (existing GCC Debug tree): `cmake --build build-dev -j4`.

## Review Focus

1. **A call method with a stale or unknown `callId`** (after Ended, after reconnect, a typo) → `Result` error with status 404, never a crash, hang or exception. Test: `VoipCall.UnknownCallIdIsAnError` (Task 1).
2. **Calls disabled, a `<call>` arrives** → exactly today's behaviour: `CallUpdate` emitted, the stanza acked as before, no `<preaccept>` sent; every call method except `rejectCall` returns error 412. Test: `VoipCall.DisabledSendsNothing` (Task 1).
3. **A listener calls back into the socket from a call event** (`acceptCall` from the `CallUpdate` "offer" listener, `terminateCall` from `CallStateChanged`) → no deadlock, the action happens. Test: `VoipCall.ActionsFromListenersDoNotDeadlock` (Task 1).
4. **Connection drops with a call live** → one `CallStateChanged{Ended, "connection_closed"}` per live call, media threads stopped, nothing emitted after the socket is destroyed. Test: `VoipCall.ConnectionCloseEndsLiveCalls` (Task 1).
5. **Malformed wire data after conversion** (truncated binary node, bad JSON, garbage Signal message) → a `Result` error reaches the handler that logs/drops it; nothing escapes the worker. Covered by the existing fuzz targets replayed in ctest, which must stay green after Tasks 3–4; plus `Binary.TruncatedNodeIsAnError` (Task 3).

---

## Part A — calls inside the socket

### Task 1: Calls as a socket layer — `CallsSocket`, events on `sock.ev`

**Files:**
- Modify: `src/voip/call.h` (public types only), `src/voip/call.cpp`, `src/voip/media.h`, `src/voip/media.cpp`
- Create: `src/voip/call_engine.h` (internal: `Call`, `CallEngine`, `CallPort`, `MediaParams`, `CallMedia`, `MediaStarter`)
- Create: `src/socket/calls.h`, `src/socket/calls.cpp` (the layer + `SocketPort`, moved from `call.cpp`)
- Modify: `src/socket/make_socket.h` (`using WASocketFull = CallsSocket;`), `src/config.h` (`voip::CallOptions calls;` in `auth::Config`), `src/baileys.h` (include `socket/calls.h`, `voip/audio_io.h`), `CMakeLists.txt` (new source)
- Modify tests: `tests/voip/test_voip_media.cpp`, `tests/fuzz/fuzz_call_engine.cpp`, `tests/voip/test_voip_call.cpp`
- Modify: `examples/call_bot.cpp`, `examples/common/example.h/.cpp`

**Interfaces:**
- Produces (public, `src/voip/call.h`, namespace `wa::voip`) — kept as today: `CallPhase`, `AudioSource`, `AudioSink`, `VideoFrame`, `VideoSink`, `VideoState`; new:
  ```cpp
  struct MediaParams; class CallMedia;  // call_engine.h
  using MediaStarter = std::function<std::unique_ptr<CallMedia>(MediaParams)>;
  struct CallOptions {                       // was CallClientOptions
    bool enabled = false;
    AudioCodecPolicy codecPolicy = AudioCodecPolicy::Auto;
    std::chrono::milliseconds acceptFallback{3000};
    std::chrono::milliseconds relayTimeout{12000};
    MediaStarter startMedia;                 // empty: startRelayMedia
  };
  struct CallInfo { std::string callId, peer; bool incoming, video; CallPhase phase; AudioCodec codec;
                    bool muted, sendingVideo, receivingVideo; };
  struct CallStateChanged { std::string callId; CallPhase phase; std::string reason; };  // reason only when Ended
  struct CallPeerMuted { std::string callId; bool muted; };
  struct CallVideoState { std::string callId; VideoState state; };
  struct CallKeyframeRequest { std::string callId; };
  ```
- Produces (internal, `src/voip/call_engine.h`):
  ```cpp
  class CallEngine {
   public:
    static std::shared_ptr<CallEngine> create(std::shared_ptr<CallPort> port, CallOptions opts, EventEmitter& ev);
    void close();                                    // today's ~CallClient: silent
    void endAll(const std::string& reason);          // emits Ended per live call (Step 7 uses it)
    std::shared_ptr<Call> dial(const std::string& target, bool video);   // throws as today (Part B converts)
    std::shared_ptr<Call> find(const std::string& callId) const;         // nullptr: unknown or ended
  };
  ```
  `Call` keeps its action/getter methods (`answer`, `reject`, `hangup`, `setMuted`, `setSource`, `setSink`, `setVideoSink`, `sendVideo`, `startVideo`, `stopVideo`, `acceptVideo`, `rejectVideo`, `setVideoOrientation`, `phase`, `codec`, ...) and loses every `setOn*`. The incoming-call callback is gone: an incoming call is found by id after `CallUpdate`.

- [ ] **Step 1: Rewrite the media tests' call setup to the new shape (failing)**

In `test_voip_media.cpp` replace `CallClient(port)` + `setOnIncomingCall` + `setOn*` with an `EventEmitter ev;`, `auto engine = CallEngine::create(port, opts, ev);`, `ev.on<CallStateChanged>(...)`, `ev.on<CallKeyframeRequest>(...)`, and `engine->find(id)` for the incoming call (its id from the offer the test injects). The "no callback after destruction" check becomes: after `engine->close()` no `CallStateChanged` is delivered. Same conversion in `fuzz_call_engine.cpp` (invariant unchanged: after `close()` every call is Ended, every started media stopped, no event emitted).

- [ ] **Step 2: Build, verify it fails to compile** — `cmake --build build-dev -j4 --target test_voip_media fuzz_call_engine` → errors on `CallEngine::create` / `CallStateChanged`.

- [ ] **Step 3: Implement the split (engine side)**

Move the engine/`Call`/port/media-seam declarations to `call_engine.h`; `CallEngine` gains `EventEmitter& ev_`. Every place that invoked `onPhase_`/`onEnd_`/`onPeerMute_`/`onVideoState_`/`onKeyframeRequest_` emits the matching event instead, **always through `port_->schedule(0ms, ...)`** so events reach listeners on the socket worker and never under engine locks (fixes today's "callbacks on the calling thread of answer()"); `endAll` runs on the worker and emits directly. Remove the "no video listener → auto-accept" path (call.cpp ~306): a peer upgrade request now only emits `CallVideoState{upgradeRequested=true}`. `setOnEnd`'s "replay if already ended" is not needed: `dial` failures that end a call before it returns still emit `CallStateChanged{Ended}`. Delete `CallClient`; `SocketPort` moves to `src/socket/calls.cpp` (Step 7).

- [ ] **Step 4: Run** — `cmake --build build-dev -j4 --target test_voip_media fuzz_call_engine && ctest --test-dir build-dev -R 'voip_media|fuzz_call' --output-on-failure` → pass (`test_voip_call` is converted in Step 5 and does not build until then).

**Socket-side interfaces:**
- Produces (`wa::socket::CallsSocket : public CommunitiesSocket`). Return types are `Result` from the start; until Part B's foundation (Task 3) lands, write them as `std::expected<T, WaError>` and convert engine throws at this boundary with one local `try/catch (const WaError&)` per method:
  ```cpp
  struct OfferCallOptions { bool video = false; };
  [[nodiscard]] std::expected<std::string, WaError> offerCall(const std::string& target, OfferCallOptions o = {});
  [[nodiscard]] std::expected<void, WaError> acceptCall(const std::string& callId);
  [[nodiscard]] std::expected<void, WaError> rejectCall(const std::string& callId, const std::string& callFrom);  // hides the base
  [[nodiscard]] std::expected<void, WaError> terminateCall(const std::string& callId);
  [[nodiscard]] std::expected<void, WaError> setCallMuted(const std::string& callId, bool muted);
  [[nodiscard]] std::expected<void, WaError> setCallAudio(const std::string& callId, std::shared_ptr<voip::AudioSource>, std::shared_ptr<voip::AudioSink>);
  [[nodiscard]] std::expected<void, WaError> setCallVideoSink(const std::string& callId, std::shared_ptr<voip::VideoSink>);
  [[nodiscard]] std::expected<void, WaError> startCallVideo(const std::string& callId);   // also stop/accept/rejectCallVideo
  [[nodiscard]] std::expected<void, WaError> setCallVideoOrientation(const std::string& callId, int quarterTurns);
  [[nodiscard]] std::expected<void, WaError> sendCallVideo(const std::string& callId, std::span<const uint8_t> annexB, std::chrono::microseconds duration);
  [[nodiscard]] std::expected<voip::CallInfo, WaError> callInfo(const std::string& callId) const;
  ```
  Error codes: unknown/ended `callId` → 404; calls disabled → 412 ("calls disabled: Config::calls.enabled"); wrong phase (accept an outgoing call, accept twice) → 409. `rejectCall` with calls disabled or an id the engine does not know → the base `MessagesRecvSocket::rejectCall` (Baileys behaviour).
- Engine lifetime: created in the constructor when `cfg.calls.enabled`; `registerSocketEndHandler` → `engine->endAll("connection_closed")`; `~CallsSocket() { if (engine_) engine_->close(); shutdown(); }`.

- [ ] **Step 5: Convert `test_voip_call.cpp` to the socket API (failing)**

Fixture: `cfg.calls.enabled = true`; `Inbox` listens on `sock->ev` for `CallUpdate` (status `"offer"` → record id), `CallStateChanged`, `CallPeerMuted`, `CallVideoState`, `CallKeyframeRequest`; each existing scenario keeps its assertions on the stanzas the fake server sees, with `call->answer()` → `ASSERT_TRUE(sock->acceptCall(id))` and so on. `CallbacksNeverRunAfterDestruction` → `NoEventsAfterSocketDestroyed`; `PeerUpgradeAutoAcceptedWithoutListener` is deleted (behaviour removed by the spec). Add the Review Focus tests:

```cpp
TEST_F(VoipCall, UnknownCallIdIsAnError) {
  start();
  auto r = sock->acceptCall("NOPE");
  ASSERT_FALSE(r); EXPECT_EQ(r.error().statusCode, 404);
  // also after Ended: dial, peer terminates, then terminateCall(id) -> 404
}
TEST_F(VoipCall, DisabledSendsNothing) {
  start({.enabled = false});
  server.sendOffer(...);                              // existing helper
  EXPECT_TRUE(inbox.waitUpdate("offer"));             // CallUpdate still emitted
  EXPECT_FALSE(server.sawTag("preaccept", 500ms));
  EXPECT_EQ(sock->acceptCall(id).error().statusCode, 412);
}
TEST_F(VoipCall, ActionsFromListenersDoNotDeadlock) {
  start();
  sock->ev.on<CallUpdate>([&](const CallUpdate& u) { for (auto& c : u.calls) if (c.status == "offer") (void)sock->acceptCall(c.id); });
  sock->ev.on<voip::CallStateChanged>([&](const auto& s) { if (s.phase == voip::CallPhase::Connecting) (void)sock->terminateCall(s.callId); });
  server.sendOffer(...);
  EXPECT_TRUE(server.waitTag("accept", 3s)); EXPECT_TRUE(server.waitTag("terminate", 3s));
}
TEST_F(VoipCall, ConnectionCloseEndsLiveCalls) {
  start(); auto id = sock->offerCall(peer).value();
  server.dropConnection();
  EXPECT_EQ(inbox.waitEnd(id), "connection_closed");  // exactly one
}
```

(`sendOffer`, `sawTag`, `waitTag`, `dropConnection` — use what the fixture already has; add the missing ones to the fixture, not to `fake_wa_server.h`, unless the server is the only place that can do it.)

- [ ] **Step 6: Build, verify it fails** — `cmake --build build-dev -j4 --target test_voip_call` → `offerCall` not a member.

- [ ] **Step 7: Implement `CallsSocket`** as specified above; move `SocketPort` into `calls.cpp`. `IncomingPreacceptsImmediately` must still pass (preaccept automatic when enabled).

Port `examples/call_bot.cpp` in the same step (the example must keep building): `cfg.calls.enabled = true` (+ `codecPolicy` for `--opus`); `CallUpdate` "offer" listener → `setCallAudio`, `setCallVideoSink`, `acceptCall` (or `rejectCall` in dial mode); `CallStateChanged` Ended → stop that call's feeder thread; `CallVideoState{upgradeRequested}` → `acceptCallVideo` (+ `startCallVideo` if it has video); dial in `onOpen` via `offerCall`; feeder thread uses `sendCallVideo(id, ...)` and stops on its error. No per-connection object, no teardown ordering. Also drop `example::Hooks::teardown` if call_bot was its only user (`grep -rn teardown examples`).


- [ ] **Step 8: Run** — `cmake --build build-dev -j4 && ctest --test-dir build-dev -R 'voip|fuzz_call' --output-on-failure` → pass; `./build-dev/examples/call_bot` → usage, exit 2; then `JOBS=4 BAILEYS_CHECK_CTEST_ARGS="-E ^net$" tools/check.sh quick` → green (TSan matters here: event hops).

- [ ] **Step 9: Commit** — `git commit -m "socket: CallsSocket — calls through sock.ev and callId methods"`

### Task 2: README and `wa::` names on the new call API

**Files:**
- Modify: `README.md` ("Calls (VoIP)" section), `src/baileys.h`

**Interfaces:**
- Consumes: Task 1's socket methods and events.
- Produces: `baileys.h` lifts into `wa::` (using-declarations): `socket::makeWASocket`, `socket::WASocketFull`, `auth::Config`, `auth::MultiFileAuthState`, `auth::AuthState`, the call types/events from `voip/call.h`, `voip::wavSource`, `voip::wavRecorder`, `voip::pcmSink`, `voip::annexBRecorder`. Event structs in `wa::socket` that users name (`ConnectionUpdate`, `CredsUpdate`) too.

- [ ] **Step 1:** README "Calls (VoIP)": the new snippet (enable flag, offer listener, accept, events table, preaccept explained in one paragraph from the spec, "no automatic video accept"). Remove `CallClient`/`setOn*` mentions.
- [ ] **Step 2: Verify** — `./build-dev/examples/call_bot` → usage + exit 2; `grep -rn 'CallClient\|setOnPhase\|setOnIncomingCall' src examples README.md tests` → nothing.
- [ ] **Step 3: Live check (maintainer's phone)** — ask the maintainer to call the bot (answer mode, `--video clip.h264`) and to let it dial them: audio both ways, video both ways, mid-call video upgrade. Record the result in the ledger. Do not block Part B on it.
- [ ] **Step 4: Commit** — `git commit -m "README, baileys.h: calls through the socket API"`

## Part B — `std::expected` for expected errors

Each Part B task follows the same loop, which is not repeated per task:

1. **Tests first:** convert the module's `EXPECT_THROW`/`ASSERT_THROW` assertions to `Result` assertions (`ASSERT_FALSE(r); EXPECT_EQ(r.error().statusCode, N)`), and success-path calls to `.value()`/`ASSERT_TRUE`. Build → fails (types).
2. **Convert** each `throw` in the listed files by the spec rule: expected → `return wa::fail(...)`, invariant/precondition → keep the `throw` and add it to `tools/throw-allowlist.txt` with a one-line reason. Callers inside the same task are converted to propagate (`WA_TRY`). Callers in **not-yet-converted** modules wrap the call in `wa::orThrow(...)` so their behaviour is unchanged.
3. **Catches:** a `catch` that only translated an error now disappears; a `catch (const std::exception&)` around a handler (log and drop) stays until the module it wraps no longer throws, then becomes an `if (!r) log(...)`.
4. **Run** `cmake --build build-dev -j4 -DBAILEYS_WERROR=ON` (configure once with it), `ctest --test-dir build-dev -E '^net$' --output-on-failure`, then `JOBS=4 BAILEYS_CHECK_CTEST_ARGS="-E ^net$" tools/check.sh quick`. All green.
5. **Commit** `refactor(<module>): expected errors as wa::Result`.

Status codes: keep today's codes where a `WaError` already carried one; new ones: 400 malformed input/data, 401 not authorized/no session, 404 not found, 408 timeout, 409 wrong state, 412 precondition (feature disabled), 428 connection closed, 500 internal. Former exception types become a tag in `WaError::data`: `"net"`, `"signal"`, `"signal.untrusted_identity"`, `"signal.session"`, `"signal.message_counter"`, `"signal.prekey"`, `"appstate.missing_key"` — every `catch` that told them apart by type checks the tag instead.

### Task 3: Foundation + json, binary, crypto, wam

**Files:**
- Modify: `src/wa_error.h`; `src/json.h/.cpp` (13), `src/binary/decode.cpp` (14), `src/binary/encode.cpp` (4), `src/binary/node_utils.cpp` (1), `src/crypto/curve.cpp` (7), `src/crypto/cipher.cpp` (2), `src/wam/encode.cpp` (4) and their headers
- Create: `tools/throw-allowlist.txt`, `tests/test_result.cpp`
- Modify: `tools/check.sh` (throw gate, report-only until Task 9), `tests/CMakeLists.txt`

**Interfaces:**
- Produces (`src/wa_error.h`, namespace `wa`):
  ```cpp
  template <class T> using Result = std::expected<T, WaError>;
  [[nodiscard]] inline std::unexpected<WaError> fail(std::string message, int code = 500, std::string data = {});
  template <class T> T orThrow(Result<T> r);   // transitional: throws r.error() (the WaError itself); void overload
  // WA_TRY(var, expr): declares `auto var` from a Result or returns its error from the enclosing function.
  // WA_TRY_VOID(expr): the same for Result<void>.  Plain if/return, no statement-expressions.
  ```
  `WaError` keeps deriving from `std::runtime_error` (so `orThrow` callers' `catch (const WaError&)` and `catch (const std::exception&)` keep working).
- Throw gate: `tools/check.sh` greps `\bthrow\b` in `src/` (excluding comments, `src/sctp`, `src/voip/mlow`, `src/wa_error.h` `orThrow`) and fails on any line not in `tools/throw-allowlist.txt` (`path:snippet  # reason`). Until Task 9 it only reports.

- [ ] **Step 1: Write `tests/test_result.cpp`** — `Result.TryPropagatesError` (a function using `WA_TRY` on a failing `Result<int>` returns that `WaError` with its code), `Result.TryVoid`, `Result.OrThrowThrowsTheWaError` (`EXPECT_THROW(orThrow(Result<int>(fail("x", 404))), WaError)` and the caught code is 404), `Result.FailKeepsData`. Plus `Binary.TruncatedNodeIsAnError` (decode of a valid node cut by one byte → error 400, no exception).
- [ ] **Step 2–5:** the loop above for the listed files. Public functions here (`decodeBinaryNode`, `encodeBinaryNode`, JSON accessors, curve/cipher ops, `encodeWAM`) return `Result`. JSON accessors over **our own** documents (written by us a few lines earlier) may stay throwing as invariant guards — list them.

### Task 4: net

**Files:** `src/net/net.h/.cpp` (32), `src/net/tls.cpp` (12), `src/net/sockets.h`, `src/net/sockets_posix.cpp`, `src/net/sockets_win32.cpp`, `src/net/sockets_symbian.cpp` (7 total); `tests/test_net.cpp`, `tests/test_sockets.cpp`

**Interfaces:** `net::NetError` is removed; `parseUrl`, `resolve`, `connect`, TLS handshake/read/write return `Result` with `data = "net"`. The win32/Symbian backends cannot be built here: convert them by the same pattern as posix and say so in the commit message.

- [ ] Steps: the loop. README's "a backend's `resolve()` throws `NetError`" sentence is updated in this task.

### Task 5: noise and signal

**Files:** `src/noise/noise_handler.cpp` (7); `src/signal/errors.h` (types removed), `session_cipher.cpp` (20), `group/group_cipher.cpp` (13), `signal_crypto.cpp` (7), `session_builder.cpp` (7), `session_record.cpp` (6), `repository.cpp` (4), `protocol_address.cpp` (2), `keyhelper.cpp` (1); `tests/test_signal.cpp`, `test_signal_interop.cpp`, `test_repository.cpp`, `test_noise.cpp`

**Interfaces:** `SignalRepository::encryptMessage/decryptMessage/...` return `Result`; decrypt failures of peer data are expected (tags above). Callers in `src/socket` and `src/voip` use `orThrow` until Tasks 8–9.

- [ ] Steps: the loop.

### Task 6: auth and the user-implemented stores

**Files:** `src/auth/keys.h/.cpp` (11), `src/auth/validate_connection.cpp` (11), `src/auth/auth_state.*`, `src/utils/cache_store.h`; `tests/test_auth_state.cpp`, `test_creds.cpp`, `test_validate_connection.cpp`, `tests/signal_test_store.h`

**Interfaces (user-implemented, breaking):**
```cpp
class SignalKeyStore {
  virtual Result<KeyValues> get(const std::string& type, const std::vector<std::string>& ids) = 0;
  virtual Result<void> set(const KeyDataSet& data) = 0;
  virtual Result<void> clear() { return {}; }
};
```
`CacheStore::get` stays `optional` (a miss is normal); `set/del/flushAll` stay `void` (a cache that fails just misses). `MultiFileAuthState` construction/`saveCreds` return `Result` (file I/O) — construction through a static `MultiFileAuthState::open(path) -> Result<MultiFileAuthState>`.

- [ ] Steps: the loop; `README.md` custom-store snippet updated.

### Task 7: utils

**Files:** `src/utils/chat_utils.cpp` (16, `MissingAppStateKeyError` removed), `http.cpp` (13), `media.cpp` (12), `decode_wa_message.cpp` (8), `messages.cpp` (7), `process_message.cpp` (4), `image.cpp` (4), `history.cpp` (4), `group_metadata.cpp` (4), `link_preview.cpp` (2), `generics.cpp` (2), `video_thumbnail.cpp` (1), `tc_token.cpp`; tests `test_media.cpp`, `test_messages.cpp`, `test_appstate.cpp`, `test_files.cpp`

**Interfaces:** public utils (`downloadContentFromMessage`, `getUrlInfo`, `extractImageThumb`, `generateWAMessage*`, `getAudioDuration`, ...) return `Result`; `fetchLatestWaWebVersion` (in `src/socket/version.cpp`) moves from `optional` to `Result` here. `VideoThumbnailer::thumbnail` keeps `optional` (no thumbnail is normal).

- [ ] Steps: the loop; examples that call these utils are converted in the same task.

### Task 8: the socket

**Files:** `src/socket/socket.h/.cpp` (19), `ws_client.cpp` (12), `usync.cpp` (1), `mex.cpp` (2), `chats.*` (6), `groups.*`, `communities.*`, `business.*` (2), `newsletter.*` (1), `messages_send.*` (15), `messages_recv.*` (6), `socket/calls.*` (Task 1's local `try/catch` removed), `make_socket.h`; `tests/test_e2e.cpp`, `tests/fake_wa_server.h`, `tests/socket_compat.h`, `tests/voip/test_voip_call.cpp`; every example under `examples/`

**Interfaces:** every public socket method that can fail returns `Result` and is `[[nodiscard]]` (≈180 methods; `query`, `waitForStanza`, `waitForConnectionUpdate`, `waitForSocketOpen` deliver 408/428 as values to the waiter). Methods returning `optional` follow the spec rule — `communityCreate`/`communityCreateGroup` → `Result<GroupMetadata>`; invite-code lookups → `Result<std::optional<...>>` only if they also can fail on the wire, which they do (an IQ) → `Result<std::string>`. `makeWASocket` returns `std::unique_ptr` as today (construction does not fail on config). `rejectCall` on `CallsSocket` and the base stays one name.

- [ ] Steps: the loop. Large: split the commits per file group (core, feature layers, messages) but keep one task gate. Examples: every one rewritten to handle `Result` (log `r.error().what()` + code), no `try` left in `examples/`.

### Task 9: voip remainder, bridge removal, gate on

**Files:** `src/voip/audio_io.cpp` (8), `keys.cpp` (1), `call.cpp` (engine internals: `dial` → `Result<std::shared_ptr<Call>>`), `media.cpp`, `dtls.cpp`, `stanza.cpp` (catches); `src/wa_error.h` (`orThrow` deleted); `tools/check.sh` (throw gate fails the run); `tools/throw-allowlist.txt` final

- [ ] **Step 1:** convert the files by the loop; `wavSource`/`wavRecorder`/`annexBRecorder` return `Result<std::shared_ptr<...>>` (file I/O).
- [ ] **Step 2:** delete `orThrow`; build → every remaining use is a compile error; convert each.
- [ ] **Step 3:** `grep -rn 'catch' src | grep -v -E 'src/(sctp|voip/mlow)/'` — each remaining catch is either a std/third-party boundary (listed in the allowlist file's catch section with a reason) or a top-level "user listener threw" guard that existed before (spec: kept).
- [ ] **Step 4:** switch the throw gate to failing; `JOBS=4 BAILEYS_CHECK_CTEST_ARGS="-E ^net$" tools/check.sh quick` → green including the gate.
- [ ] **Step 5:** ask the maintainer whether to run `tools/check.sh full` now (~10 h); if yes, run it in the background with `JOBS=4` and record the result in the ledger.
- [ ] **Step 6: Commit** — `git commit -m "refactor: no exceptions for expected errors; throw gate on"`

---

## Self-review notes

- Spec coverage: goals 1–4 (incl. enabled flag, auto preaccept only, no auto video accept, Ended on close) → Task 1; goal 5 → Tasks 3–9; goal 6 → Task 2; anti-goal "no throwing variants" → `orThrow` deleted in Task 9; "no silent drops" → `[[nodiscard]]` + `-Werror` in every Part B loop; README/examples → Tasks 2, 4, 6, 7, 8.
- Order: Part A does not depend on Part B (Task 1 writes `std::expected` directly). Part B is bottom-up so `orThrow` only ever bridges a converted callee to an unconverted caller.
- Counts per file are today's (`grep -rn '\bthrow\b'`), for sizing only.
