# baileys-cpp: one API shape — design

Worked out with the maintainer on 2026-11-02, after 1:1 audio and video calls were confirmed
live. Branch `voip`.

## Why

The library grew two ways of talking to its user. The socket is a Baileys port:
`makeWASocket(config, auth)`, typed events through `sock.ev.on<E>()` / `ev.off(id)`, methods
on the socket keyed by JIDs and ids. Calls (`src/voip/call.h`) arrived as a second library
next to it: a `CallClient` object built on the socket, a `Call` handle per call, one setter per
callback (`setOnPhase`, `setOnEnd`, `setOnPeerMute`, `setOnVideoState`, `setOnKeyframeRequest`,
`setOnIncomingCall`), its own options struct, its own lifetime rules (destroy the `CallClient`
before its socket, rebuild it on every reconnect — see `examples/common` `Hooks::teardown`).
The maintainer, writing `examples/call_bot.cpp`, felt the seam exactly there: *"callbacks were
done through set..., not like the socket's"*.

Errors are the second seam: today everything throws `WaError` and the user has to remember a
`try`. The maintainer wants **`std::expected` for errors, in the public API and inside the
library**, following the rule *"exceptions for exceptional, rare, unexpected cases;
`std::expected` for errors that are expected"* (their chosen strategy, from a Stack Overflow
answer citing C++ Core Guidelines E.1).

Success: a user who knows how to send a message and listen to `messages.upsert` already knows
how to place a call, answer one and follow it — same object, same event mechanism, same way
of getting an error back — and every failure the user can reasonably expect comes back as a
value, never as an exception.

## Goals

1. **The socket is the single point of everything that comes from WhatsApp** (maintainer).
   Calls become a layer of the socket like groups, chats or newsletters. `CallClient` and the
   public `Call` handle go away.
2. **Every event goes through `sock.ev`** (maintainer). No `setOn...` callbacks anywhere in
   the public API.
3. **Actions are socket methods keyed by `callId`** (maintainer approved this proposal), the
   way Baileys' `rejectCall(callId, from)` already works.
4. **Call handling belongs to the user entirely** (maintainer): the library decides nothing on
   the user's behalf — no automatic preaccept, no automatic video accept. Calls are off unless
   the user turns them on.
5. **Expected errors are `std::expected<T, WaError>`, everywhere** (maintainer): public API and
   internals. Exceptions remain only for the exceptional (see Part B).
6. **One include, one namespace for the common user** (my proposal, not objected to):
   `baileys.h` also brings in calls, and lifts the names an ordinary user needs into `wa::`.

## Non-goals

- Renaming or moving internal namespaces/files (`wa::socket`, `wa::auth`, `wa::voip`,
  `wa::utils` stay where they are; goal 6 is done with using-declarations).
- Reshaping Baileys-parity surfaces that already follow the socket's model: `onNode`,
  `registerSocketEndHandler`, `waitForStanza`, `eventBuffer().process`, `log::setSink` /
  `Config::logger`, pluggable interfaces and `Config` function hooks. Only their error
  reporting changes, per Part B.
- Making the code measurably faster. The maintainer expected `expected` to be faster; it is
  not, measurably: errors here are network replies and timeouts (ms–s), a throw costs µs, and
  the happy path costs ~nothing either way. The gain is that expected failures are visible in
  types and `[[nodiscard]]` makes the compiler insist they are handled.
- A library build without exceptions, and a full Symbian build of the library (maintainer:
  not needed now). The Symbian socket backend stays as it is.
- Group calls, reactions (VoIP plan Task 13).

## Anti-goals

- Keeping throwing variants next to the `expected` ones. One way only; this is a breaking
  change, examples and tests are rewritten (my call: the maintainer named no external code
  to protect).
- Any change of messaging behaviour on the wire. Call signaling changes only where goal 4
  says so (no automatic preaccept / video accept); everything else is a shape change and
  every existing test scenario must still pass, rewritten to the new API.
- Silently swallowed errors: an `expected` that is dropped unhandled must be a compiler
  warning (`[[nodiscard]]`), and `-Werror` builds must stay green.
- A second event mechanism for calls (an `ev` on some call object): the socket's `ev` only.

## Part A — calls inside the socket

### Shape

A new socket layer (e.g. `CallsSocket`) on top of `CommunitiesSocket`; `WASocketFull` becomes
it. The call engine (`CallEngine`, today behind `CallClient`) is owned by that layer and
ended in its destructor (live calls terminated silently, as `~CallClient` does today).
Nothing to rebuild per reconnect: a socket already is one connection, and its calls die with
it. VoIP is always compiled into the library (as today; there is no build option for it).

**Off by default** (maintainer): `Config::calls.enabled = false`. Disabled, the socket
behaves exactly as today — `CallUpdate` events, Baileys' `rejectCall`, nothing else; the
engine never touches a call stanza. Enabled, the engine tracks calls and the call methods
below work.

**No automatic decisions** (maintainer). An incoming offer only produces the `CallUpdate`
"offer" event; the engine sends nothing until the user acts. Today's automatic `<preaccept>`
on receipt is removed; **the user sends it** with `preacceptCall(callId)` (maintainer).
What preaccept does, for the README: it tells the caller our device rings (their UI goes
from "Calling" to "Ringing"), keeps the offer alive, starts relay election early (so media
connects at once on accept) and announces our capability (MLow/video). Real phones send it
on receipt of every offer, declined calls included — it means "ringing", not "answering".
`acceptCall` never sends a preaccept by itself; accepting without one is allowed (see
Risks).
A peer's request to turn on video only produces `CallVideoState{upgradeRequested}`; nothing
is accepted until the user calls `acceptCallVideo`. This replaces today's "no video callback
= auto-accept" (README to be updated).

When the connection closes, every live call emits `CallStateChanged{Ended}` with a
connection-closed reason (so per-call threads such as call_bot's video feeders have an event
to stop on); destroying the socket afterwards is silent. (My call.)

Options: `CallClientOptions` moves into `Config::calls`, including `startMedia` (the media
seam the tests use).

`CallPort` stays as the engine's internal view of the socket (tests and `fuzz_call_engine`
plug a fake into it); it is no longer public API.

### Events (all on `sock.ev`, all carry `callId`)

- **Incoming call** = the existing Baileys event `CallUpdate` with status `"offer"` — exactly
  how Baileys users detect a call today. No separate `CallIncoming` event. (My proposal; the
  maintainer did not object.)
- New, only where Baileys has nothing:
  - `CallStateChanged { callId, phase, reason }` — phase as today's `CallPhase`
    (Calling, Ringing, Connecting, Active, Ended); `reason` set when Ended.
  - `CallPeerMuted { callId, muted }`
  - `CallVideoState { callId, VideoState }`
  - `CallKeyframeRequest { callId }`
- Events are emitted on the socket worker like every other event (today's call callbacks run
  partly on the worker and partly on the calling thread of `answer()/hangup()` — that
  difference goes away).

### Actions (socket methods, all return `std::expected`)

Names are a proposal; the builder may adjust them to Baileys' naming habits:

```cpp
offerCall(target, {.video = bool}) -> std::expected<std::string /*callId*/, WaError>
preacceptCall(callId)       // incoming: "our device rings" (user's choice, never automatic)
acceptCall(callId)          // incoming; does not send a preaccept itself
rejectCall(callId, from)    // existing Baileys method; routes through the engine for its calls
terminateCall(callId)       // hang up
setCallMuted(callId, bool)
setCallAudio(callId, std::shared_ptr<AudioSource>, std::shared_ptr<AudioSink>)
setCallVideoSink(callId, std::shared_ptr<VideoSink>)
startCallVideo / stopCallVideo / acceptCallVideo / rejectCallVideo (callId)
setCallVideoOrientation(callId, quarterTurns)
sendCallVideo(callId, annexB, duration)
callInfo(callId) -> phase, codec, muted, video flags   // replaces Call's getters
```

An unknown or already-ended `callId` returns an error (404-like), never crashes or blocks.
With calls disabled, every call method except Baileys' `rejectCall` returns an error.

## Part B — errors: `std::expected` for the expected, exceptions for the exceptional

### The rule (maintainer)

- **Expected error → `std::expected<T, WaError>`.** Anything that happens in normal operation
  of a network library: connection lost / timeout (408/428), the server's `<error>`, peer or
  item not found, invalid input from the user (bad JID, phone number, file), **malformed or
  undecryptable data from the network** (wire data is untrusted, so decode/decrypt failures
  are expected), file I/O failures, a user-implemented store reporting a failure.
- **Exceptional → exception.** Broken internal invariants (a bug), `std::bad_alloc`, misuse
  that a correct program never does (precondition violations). Rare by definition; a
  function that returns `expected` may still throw for these, so it is not `noexcept`
  unless it truly cannot throw.

### Application

- **Error type:** `WaError` stays (message, `statusCode`, `data`). Whether it keeps deriving
  from `std::runtime_error` is the builder's call.
- **Public API:** every function with an expected failure returns `std::expected<T,
  WaError>` (`std::expected<void, WaError>` for today's `void`), `[[nodiscard]]`.
- **`optional` is not an error channel:** functions returning `optional` because "absent" is
  a normal answer (lookups, Baileys' `undefined`) keep it; those whose `nullopt`/`false`
  hides a failure (e.g. `communityCreate` "cannot be fetched", `fetchLatestWaWebVersion`)
  become `expected`. (My call.)
- **Internals:** converted by the same rule (maintainer). Size today: ~340 `throw` and ~120
  `catch` in ~41k lines of `src/` (utils 77, socket 64, net 51, signal 60, auth 22, binary
  19, voip 18, json 13, crypto 9, noise 7, wam 4). Nearly all are expected errors and become
  values; the few that guard invariants stay throws. `src/sctp/` and `src/voip/mlow/` already
  report errors as values.
- **Distinct exception types** (`SignalError`, `NetError`, `MissingAppStateKeyError`, ...)
  become `WaError` values; callers that told them apart by type use the status code/data.
- **Interfaces the user implements** (`SignalKeyStore`, `CacheStore`, net backends, `Config`
  hooks such as `getMessage`): those with an expected failure (storage/network) return
  `expected`; `AudioSource`/`AudioSink`/`VideoSink`/`VideoThumbnailer` have none and keep
  their signatures. An exception thrown out of user code is exceptional: the library does
  not catch it to convert it (my call, under the maintainer's rule).
- **Exceptions from std/third-party calls** that signal expected failures (parsing numbers,
  filesystem): use the non-throwing variant (`std::from_chars`, `std::filesystem` with
  `std::error_code`, ...) or catch at that call and convert.
- **Constructors:** failing work moves to factories returning `expected` where the failure is
  expected (e.g. `makeWASocket` if construction can fail on bad config).
- **Threads:** paths that today throw across a wait (`query()` → 408/428, `waitForStanza`,
  `waitForConnectionUpdate`, `waitForSocketOpen`) return the error as a value to the waiter.
- **Propagation helper:** C++23 has no `?` operator. A small helper/macro for "return the error
  if any" is expected; it must compile on GCC, Clang and MSVC (win32 backend) — so no GCC
  statement-expressions.
- **Proof of done:** every `throw` left in `src/` is an invariant/precondition guard, listed
  and justified (e.g. a short table in the plan's ledger), and a `tools/check.sh` grep keeps
  new throws from creeping in outside the allowed list.

## Order

Part A first: it is the maintainer's original ask and smaller. New call methods are written
returning `expected` from the start (wrapping the engine's current throws), so Part A does
not wait for Part B. Part B then goes bottom-up by module (json/binary/crypto → noise/signal/
auth → net → utils → socket layers → voip), each module green (build + ctest + sanitizers)
before the next. (My call.)

## Risks

- **Accept without preaccept** has not been seen live. The phone may connect anyway, or
  connect slower (relay election starts late), or need the preaccept. The first live check
  of Part A tries both orders; the result goes into the README next to `preacceptCall`.

## Constraints (unchanged)

C++23; no new library dependency; ASan/UBSan/TSan clean; every fuzz target still builds and
runs; `tools/check.sh` matrix green; README and every example updated to the new API; Baileys
names kept wherever Baileys has the thing.

## Left to the builder

Exact method/event names within the shapes above, the propagation helper's form, the layer
class name, how `Config::calls` is laid out, which names `baileys.h` lifts into `wa::`, which
remaining throws count as invariant guards, and the order of modules inside Part B.
