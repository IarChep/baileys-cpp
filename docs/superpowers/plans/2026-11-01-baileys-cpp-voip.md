# baileys-cpp VoIP (1:1 calls) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Place, answer, reject and hang up WhatsApp 1:1 audio calls from baileys-cpp, with real two-way media (MLow audio over E2E-SRTP through a WhatsApp relay), then video and groups as follow-ups.

**Architecture:** A new `src/voip/` module, ported file-by-file from meowcaller (Go), which itself ports the whatsapp-rust VoIP stack; codec negotiation and MLow follow whatsapp-rust directly. Two subsystems have their own plans: SCTP (`2026-11-01-voip-sctp.md`, in-tree `src/sctp/`) and MLow (`2026-11-01-voip-mlow.md`, `src/voip/mlow/`). Pure functions (KDF, SRTP, RTP, STUN, stanza builders) are ported first and pinned by the upstream known-answer vectors; a `voip::CallClient` attaches to an existing `WASocketFull` the way meowcaller attaches to a `*whatsmeow.Client`, and runs one media thread per call over UDP → DTLS (mbedTLS) → SCTP → pre-negotiated DataChannel.

**Tech Stack:** C++23, mbedTLS 3.6.7 (DTLS 1.2 client, AES, HMAC-SHA1, HKDF), the existing `net::sock` backends (extended with UDP), libopus (already bundled; Opus fallback), yyjson (test vectors), GoogleTest. No new library dependency; test-only references (usrsctp, Rust harness, Go generators) per the sub-plans.

**Spec:** this document + the two sub-plans. Protocol sources are pinned in "Upstream sources" below; the module-level behaviour reference for each file is the meowcaller file it ports.

---

## 1. How WhatsApp calls work (research summary)

What meowcaller @ `c48c3e2` actually does on the wire, end to end. Everything below is
"verified live" by its authors unless marked otherwise in their code (`NOT VALIDATED`).

### 1.1 Signaling (over the existing noise/WebSocket connection)

All signaling is `<call to=… id=…><ACTION call-id=… call-creator=…>…</ACTION></call>`
stanzas. Call id = 16 random bytes, uppercase hex.

**Outgoing (we are the caller):**

1. Resolve target → LID (`lid-mapping`, else USync). Calls are addressed to the LID.
2. USync the peer's devices. Generate a random 32-byte `callKey`.
3. For each device: Signal-encrypt `Message{call{callKey}}` (padded like any message) →
   `<enc v=2 type=pkmsg|msg count=0>`. If any is `pkmsg`, append `<device-identity>`.
4. Send `<offer>` — **child order is load-bearing (server answers 439 otherwise)**:
   `privacy`(tc-token, optional) → `audio enc=opus rate=8000` → `audio … rate=16000` →
   [`video`] → `net medium=3` → `capability ver=1` (7-byte blob) →
   `enc` (one device) | `destination/to jid/enc` (several) → `encopt keygen=2` →
   [`device-identity`].
5. The server answers with `<ack class="call" type="offer">` that carries the
   **relay allocation** (`<relay>`: `<key>`, indexed `<token id>`, `<te2>` endpoints with
   6-byte IPv4:port, `relay_id`, `token_id`, `auth_token_id`, `is_fna`) and
   `<voip_settings>` JSON. whatsmeow drops `<ack>` nodes, which is why meowcaller hooks them.
6. Peer devices send `<preaccept>` (→ "ringing"), then one sends `<accept>`; the answering
   device may differ from the one we assumed → re-key the receive direction to it.
7. Media can start as soon as callKey + relay are known (before accept).

**Incoming (we are the callee):**

1. `<offer>` arrives with `<enc>` (decrypt with Signal → `Message.call.callKey`),
   `<relay>`, `<voip_settings>`, optional `<video>`. Offers with `is_call_ended=1` or a
   `terminate_reason` are notifications, not calls — ignore.
2. Send `<preaccept>` **immediately** (before the user decides): `audio rate=16000` →
   [`video`] → `encopt keygen=2` → `capability`.
3. Answer each `<relaylatency><te latency relay_name>addr</te>` probe with our own
   `<relaylatency>` (latency wire value = `0x2000000 + rttMs`).
4. On Answer(): mark accept pending; the actual `<accept>` is sent **on the caller's first
   `<mute_v2>`** (`audio rate=16000` → [`video`] → `net medium=2` → `encopt keygen=2` →
   `metadata peer_abtest_bucket_id_list=…`). Sending it earlier keeps the call ringing.
5. Media for an inbound call must allocate on the caller's **FNA** relay endpoint.

**Both:** `<terminate>`, `<reject>`, `<mute_v2 mute-state>`, `<video state=N>` (0 off,
1 on, 3/11 upgrade request, 4 accept, 5 reject, 6 stopped, 8 cancel). `<video>` stanzas
need a **typed** `<ack class=call type=video>`; a generic ack makes the peer cancel the
upgrade after ~5 s. Server `<ack class=call error=…>` = call refused.

### 1.2 Media transport

- One UDP socket → **DTLS 1.2 client** to the chosen relay endpoint (self-signed cert,
  no peer verification; DTLS is only a pipe) → **SCTP** association (port 5000) →
  **pre-negotiated DataChannel id 0, label `"pre-negotiated"`**. Every STUN/RTP/RTCP packet
  is one binary DataChannel message. This mirrors WhatsApp Web's WebRTC data channel.
- Right after the channel opens: send a **STUN Allocate** (WASM flavour: relay token,
  XOR'd relay endpoint, 9 stream descriptors with derived SSRCs, MESSAGE-INTEGRITY keyed by
  the relay `<key>`), and a WhatsApp **ping** (type `0x0801`) — before any RTP.
- Keepalive: Allocate + ping every 1 s. Never send binding requests; answer the relay's
  binding requests with binding-success (consent freshness, RFC 7675).
- Demux by first bytes: STUN (top two bits 0), RTCP (PT 192–223), RTP (version 2).

### 1.3 Media crypto

- **SSRC** per stream slot: `HKDF-SHA256(salt=LE32(slot), ikm=callId, info=participantId, 4)`
  read as LE u32. Slots: audio 0, video 2, app-data 6; the allocate advertises 9 slots in
  order `{0,1,4,2,3,5,7,8,6}`.
- **E2E SRTP keys** per participant: `master = HKDF-SHA256(salt=0^32, ikm=callKey[0:32],
  info=deviceQualifiedLid, 46)`; libsrtp AES-CM PRF with labels 0/1/2 → cipher key (16),
  auth key (20), salt (14). SRTCP uses labels 3/4/5. **Send keys from our LID, receive keys
  from the peer's LID.**
- RTP payload: AES-128-CTR with the RFC 3711 IV (salt ⊕ SSRC ⊕ 48-bit index).
- Authentication: **WARP MI tag** = first 4 bytes of `HMAC-SHA1(authKey, packet ‖ BE32(roc))`
  appended to the packet (not the SRTP 10-byte tag). ROC is tracked/estimated per stream.
- Audio RTP: payload type 120 whatever the codec; 60 ms frames at 16 kHz (960 samples).
- RTCP: SR + SDES (WhatsApp CNAME) every ~1.5 s via SRTCP; required for video to flow.
- Not used by the live 1:1 path (skip): hop-by-hop SRTP (`srtp/hbh.go`), SFrame
  (`srtp/sframe.go`), the Android allocate flavour.

### 1.4 Codec and its negotiation

- **MLow** (Meta's low-bitrate CELP codec, 16 kHz, 60 ms packets of 3 × 20 ms; Desktop also
  sends 120 ms) is the default of the official clients. Implementations: whatsapp-rust
  `wacore/src/voip/mlow` (Rust, encoder + decoder, pinned to the WhatsApp Web WASM build) and
  meowcaller's Go port of it. We port the Rust one: `2026-11-01-voip-mlow.md`.
- **Negotiation** (whatsapp-rust `wacore/src/stanza/call.rs`, PRs #1050 and #1111, live-verified
  Android ↔ Rust): capability v1 **index 31 = `use_mlow_codec_v1`**, at `capability[5] & 0x80`.
  MLow is used only if **both** sides set it; a peer that sends a valid blob without it moves
  the call to standard Opus in both directions; a peer that sends no `<capability>` changes
  nothing. Opus blobs: offer/accept `01 05 f7 09 e0 3b 13`, preaccept `01 05 f7 09 e0 3b 07`.
  An Opus `<accept>` must also carry `<voip_settings uncompressed="1">`
  `{"encode":{"use_mlow_codec_v1":"false"},"options":{"enable_48khz_rtp_clock":"false"}}`,
  otherwise Android keeps its decoder on MLow.
- Both codecs use PT 120, 16 kHz RTP clock, 960-sample steps. WhatsApp Desktop outside the MLow
  rollout sends standard Opus even on MLow-negotiated calls; the receive side recognises it
  (port of `codec_probe.rs` / `opus_packet.rs`) instead of feeding Opus to the MLow decoder.
- Policy in baileys-cpp: `AudioCodecPolicy::Auto` (default; behave like the official client,
  MLow when both sides announce it, else Opus) or `OpusOnly` (clear bit 31).

### 1.5 How meowcaller plugs into whatsmeow

| meowcaller needs | whatsmeow (hypermeow fork) API | baileys-cpp equivalent |
|---|---|---|
| typed call events | `AddEventHandler`: `CallOffer/PreAccept/Accept/RelayLatency/Transport/Terminate/Reject/UnknownCallEvent` | `onNode("CB:call", …)` + parse in `voip/` (the existing `handleCall` → `CallUpdate` stays) |
| `<ack class=call>` (relay for outgoing calls) | none — **reflection + `unsafe` write into the private `nodeHandlers` map** | `onNode("CB:ack,class:call", …)` (dispatch is a multimap, no hack needed) |
| raw `<call>` before the generic ack (`mute_v2`, `video`, group controls) | same reflection hook wrapping the `"call"` handler | new interceptor in `MessagesRecvSocket::handleCall` (Task 9) |
| send node / request-response | `DangerousInternals().SendNode`, `WaitResponse` | `WASocket::sendNode`, `query` |
| stanza id | `GenerateMessageID`, `GenerateRequestID` | `generateMessageTag()` |
| encrypt callKey per device | `DangerousInternals().EncryptMessageForDevice` + `FetchPreKeysNoError` | `assertSessions()` + `signalRepository().encryptMessage()` |
| decrypt offer `<enc>` | `DangerousInternals().DecryptDM` | `signalRepository().decryptMessage()` + unpad |
| device identity for pkmsg | `proto.Marshal(Store.Account)` | the same ADV identity `messages_send` already attaches |
| peer devices | `GetUserDevices` | `getUSyncDevices()` |
| PN → LID | `Store.LIDs.GetLIDForPN`, `GetUserInfo` | `signalRepository().lidMapping()`, USync |
| privacy token | `Store.PrivacyTokens` | tc-tokens (`utils/tc_token`) |

The whole whatsmeow coupling is ~15 call sites; baileys-cpp exposes all of it already
except the call-node interceptor.

---

## 2. Authors, upstream sources, licensing

| Project | Role in this port | Authors | License | Pin |
|---|---|---|---|---|
| [purpshell/meowcaller](https://github.com/purpshell/meowcaller) | **Direct source** of every file ported here (Go) | Rajeh Taher (`purpshell`), contributors Mariano Martín Fresno (`mnofresno`), `mestredk` | MIT, © 2026 Rajeh Taher | `c48c3e2` (2026-09-07) |
| [oxidezap/whatsapp-rust](https://github.com/oxidezap/whatsapp-rust) (`wacore/src/voip`, `src/voip`) | Original implementation meowcaller ports most modules from (stanzas, SRTP, WARP, SSRC, STUN, transport, MLow) | João Lucas de Oliveira Lopes (`jlucaso1`, ~66 of 86 voip commits), Carmine Paolino (`crmne`, video calls PR #1024), others | MIT, © 2025 João Lucas de Oliveira Lopes | `41095d4e`/`ed12f359` (as cited by meowcaller); main `0d1373a8` today |
| whatsapp-rust `wacore/src/voip/mlow`, `codec_probe.rs`, `opus_packet.rs`, `stanza/call.rs` capability logic | **Direct source** of the MLow port and the MLow/Opus negotiation | João Lucas de Oliveira Lopes (`jlucaso1`; PRs #1050, #1111) | MIT | `0d1373a8` (2026-10-31) |
| [sctplab/usrsctp](https://github.com/sctplab/usrsctp) | Test/bench oracle for our SCTP (not linked into the library) | © Randall Stewart and Michael Tüxen; main contributors Michael Tüxen (`tuexen`), Felix Weinrank (`weinrank`) | BSD-3-Clause | `c625e21950` (0.9.5.0+) |
| [nplab/ETSI-SCTP-Conformance-Testsuite](https://github.com/nplab/ETSI-SCTP-Conformance-Testsuite) | ETSI TS 102 369 test purposes, translated into our SCTP tests | nplab (FH Münster) | BSD-2-Clause | — |
| [ARM-software/optimized-routines](https://github.com/ARM-software/optimized-routines) | Deterministic `expf/logf/powf/sinf/cosf/exp/log/pow` for bit-exact MLow | Arm Ltd. | MIT OR Apache-2.0 WITH LLVM-exception | pinned in the MLow plan |
| [JotaDev66/WaCalls](https://github.com/JotaDev66/WaCalls) | Video slot SSRC and H.264 RTP demux (cited by meowcaller) | `JotaDev66`, `jobasfernandes` | MIT, © 2026 jotadev66 | `2d6a1f6` |
| [WhatsApp Calls Research Group](https://wacrg.org) | Protocol spec meowcaller and whatsapp-rust build on | WACRG contributors | — (spec, no code ported) | group-crypto `4a2d548` |
| [tulir/whatsmeow](https://github.com/tulir/whatsmeow), [polymorfa/hypermeow](https://github.com/polymorfa/hypermeow) | Host library for meowcaller — **no code ported** | Tulir Asokan; `polymorfa` | MPL-2.0 | — |

Rules for the port:

- Every ported file starts with the project's usual port header plus the chain, e.g.
  `// Port of meowcaller srtp/e2e.go @ c48c3e2 (Rajeh Taher, MIT), itself a port of
  // whatsapp-rust wacore/src/voip/e2e_srtp.rs (João Lucas de Oliveira Lopes, MIT).`
- `src/voip/LICENSE-THIRD-PARTY` carries the MIT notices (meowcaller, whatsapp-rust, WaCalls) verbatim; `src/voip/mlow/LICENSE-optimized-routines` the Arm notice; usrsctp/nplab notices live next to the tests that use them (MIT requires the
  copyright + permission notice in copies of substantial portions). README's dependency /
  credits table gets a "VoIP" row linking it.
- Vectors copied from meowcaller (`*/testdata/*.json`, `mlow/*.bin`) go under
  `tests/voip/vectors/` with a `SOURCE.md` naming the origin commit.
- Commits that port a module say so in the message ("ported from meowcaller …").
- Note for the maintainer, not a code task: MLow tables were extracted from WhatsApp Web's
  WASM build; meowcaller's `DISCLAIMER.md` (research/interoperability, own accounts only)
  applies to us too and is linked from the README section.

---

## Global Constraints

- C++23 (project-wide since 2026-11-01), the repo's `.clang-format`/`.clang-tidy`; namespace `wa::voip`.
- **Definition of done, every task in all three plans:** `tools/check.sh quick` green (GCC hardened Debug, Clang ASan+UBSan+integer, Clang TSan, corpus replay) and the task's fuzz targets (Task 0 table) ran their budget with zero findings. A phase is done when `tools/check.sh full` is green. Sanitizer findings are fixed at the root, never suppressed in `src/`.
- Code in `src/voip/` and `src/sctp/` treats every integer wrap as a bug unless it goes through `wrappingAdd/wrappingSub` (Task 0).
- No new library dependency. SCTP is in-tree (`src/sctp/`, own plan); MLow is in-tree (own plan); Opus uses the bundled libopus, so VoIP requires `BAILEYS_WITH_OPUS=ON`.
- All network I/O goes through `net::sock` (`src/net/sockets.h`); nothing in `src/voip`
  includes a platform socket header. All three backends (posix, win32, symbian) implement
  the new UDP calls.
- Crypto only through `src/crypto/cipher.h` (+ new HMAC-SHA1 / AES-ECB block helpers there).
- Byte-exact: every builder/derivation is pinned by an upstream vector; nothing is
  "approximately right" on the wire.
- Key material (`callKey`, derived keys) is wiped (`mbedtls_platform_zeroize`) when a call
  ends.
- Signaling handlers run on the socket worker thread; media runs on one thread per call;
  user callbacks are invoked on the media thread (audio) or worker thread (call events),
  documented in the header.
- Audio format at the API: 16 kHz mono `float` PCM, 960-sample (60 ms) frames.

## Review Focus

1. **Answer before the first `<mute_v2>` / never arrives** — accept must still go out
   (fallback timer 3 s) and the call must not hang in Connecting. Test in Task 10.
2. **Answering device ≠ device we keyed for** (multi-device peer) — receive keys must be
   re-derived for `accept.from`; packets keyed for the wrong LID must fail auth, not play
   noise. Test in Task 10 (`RekeysReceiveOnAcceptFromOtherDevice`).
3. **Relay sends nothing back** (allocate rejected / UDP blocked) — call ends with
   reason `"relay_timeout"` after 12 s instead of hanging. Test in Task 11.
4. **Socket disconnect / `CallClient` destroyed mid-call** — media threads join, no
   callback after destruction. Test in Task 11 (`DestroyDuringActiveCallJoins`).
5. **RTP sequence wrap (65535 → 0) and reordering** — ROC estimate must keep auth working
   across the wrap. Test in Task 2 (`RocSurvivesWrapAndReorder`).

---

## 3. File structure

```
src/voip/
  LICENSE-THIRD-PARTY      MIT notices (meowcaller, whatsapp-rust, WaCalls)
  keys.h/.cpp              E2E SRTP key schedule, WARP tag, SSRC derivation, participant id
  rtp.h/.cpp               RTP header encode/parse, RtpStream, ROC trackers
  rtcp.h/.cpp              SR / SDES / compact 208/209 / PLI builders, reception stats, SRTCP
  stun.h/.cpp              Allocate (WASM), ping, binding success, parsers, classify
  dtls.h/.cpp              mbedTLS DTLS client over a UDP Fd
  relay.h/.cpp             RelayChannel = UDP+DTLS+SCTP; relay data parse + endpoint choice
  stanza.h/.cpp            call stanza builders/parsers, voip_settings
  mlow/…                   MLow codec (see 2026-11-01-voip-mlow.md)
  codec.h/.cpp             AudioCodec (MLow | Opus via libopus), negotiation, inbound Opus probe
  media.h/.cpp             per-call media thread: allocate, keepalive, tx/rx, playout
  call.h/.cpp              Call (public handle) + CallClient (signaling engine)
  audio_io.h/.cpp          WAV source/sink, PCM callback sink
tests/voip/
  vectors/                 copied upstream KATs + SOURCE.md; signaling_vectors.json (generated)
  gen/main.go              Go generator for signaling vectors (uses meowcaller as a module)
  test_voip_keys.cpp, test_voip_rtp.cpp, test_voip_stun.cpp,
  test_voip_stanza.cpp, test_voip_codec.cpp, test_voip_call.cpp
src/sctp/, tests/sctp/     see 2026-11-01-voip-sctp.md
examples/call_bot.cpp      answer, play a WAV, record the caller to WAV; or dial a number
cmake/Sanitizers.cmake, cmake/Fuzzing.cmake, tests/fuzz/, tools/check.sh   Task 0
```

Modified: `src/net/sockets.h` + the three backends (UDP), `src/crypto/cipher.h/.cpp`
(HMAC-SHA1, AES block), `src/socket/messages_recv.h/.cpp` (call interceptor),
`CMakeLists.txt` (`BAILEYS_WITH_VOIP`, default ON), `tests/CMakeLists.txt`, `README.md`.

Out of scope (skip, add when asked): meowcaller `diag/` capture tooling, `examples/web`,
malgo speaker, MP3 source, HBH SRTP, SFrame, Android allocate flavour, call links.

---

## Phase 0 — runtime-safety harness (prerequisite of every task in all three plans)

### Task 0: Sanitizer builds, fuzzing infrastructure, check matrix

The repo has no sanitizer options, no fuzz targets and no CI today. This task adds them once,
for the whole library, so every later task (here, in the SCTP plan and in the MLow plan) only
adds its own targets and runs `tools/check.sh`.

**Files:** Create `cmake/Sanitizers.cmake`, `cmake/Fuzzing.cmake`, `tests/fuzz/{CMakeLists.txt,README.md,replay_main.cpp}`, `tests/fuzz/third_party/FuzzedDataProvider.h` (vendored from LLVM, Apache-2.0 WITH LLVM-exception, licence alongside), `tests/fuzz/{corpus,regressions,dict}/`, `tests/sanitizer_canaries.cpp`, `tests/tsan.supp`, `tools/check.sh`; Modify `CMakeLists.txt`, `tests/CMakeLists.txt`, `third_party/CMakeLists.txt`, `README.md` (Development section).

**Build options (all default OFF):**

| Option | Effect |
|---|---|
| `BAILEYS_SANITIZE=address,undefined` | `-fsanitize=address,undefined,float-cast-overflow -fno-sanitize-recover=all -fno-omit-frame-pointer -g`, LeakSanitizer on; `ASAN_OPTIONS=detect_stack_use_after_return=1:strict_string_checks=1:check_initialization_order=1:strict_init_order=1:detect_leaks=1` set by ctest. Clang additionally: `unsigned-integer-overflow,implicit-integer-truncation,implicit-integer-sign-change` **for `src/sctp/` and `src/voip/` only** (they are written to be checked: every intentional wrap goes through `wrappingAdd/wrappingSub` helpers in `src/utils/wrapping.h` marked `[[clang::no_sanitize("unsigned-integer-overflow")]]` — the C++ equivalent of Rust's explicit `wrapping_*`, which also makes MLow behave like a Rust debug build, where overflow panics). |
| `BAILEYS_SANITIZE=thread` | `-fsanitize=thread`, `TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1:suppressions=tests/tsan.supp`. Suppressions only for third-party code, each with a reason; never for `src/`. |
| `BAILEYS_SANITIZE=memory` (Clang) | `-fsanitize=memory -fsanitize-memory-track-origins=2`. MSan needs every linked object instrumented; system protobuf/zlib are not, so this mode builds only the targets that don't link them: `sctp_tests`, `mlow_tests`, `voip_pure_tests` (Tasks 1–4) and their fuzz replays. Needs an MSan-instrumented libc++ (`MSAN_LIBCXX_DIR`); `check.sh` skips with a message without it. |
| `BAILEYS_SANITIZE_FLOAT_AUDIT=ON` | adds `float-divide-by-zero` as a **non-fatal** report (MLow follows Rust's IEEE semantics, where ±inf/NaN from division may be intended; every report is reviewed and either fixed or listed in `src/voip/mlow/FLOAT_AUDIT.md` with the Rust line it mirrors). |
| `BAILEYS_FUZZ=ON` (Clang) | builds every `tests/fuzz/fuzz_<name>.cpp` as a libFuzzer binary with `-fsanitize=fuzzer,address,undefined`. |
| always | every fuzz source is also built (any compiler) into `fuzz_replay_<name>` = the target + `replay_main.cpp`, registered in ctest; it runs every file in `corpus/<name>/` and `regressions/<name>/`. Every crash ever found is a permanent regression test, in GCC and MSVC builds too. |
| sanitizer/Debug builds | hardened standard library: `_GLIBCXX_ASSERTIONS`, `_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_DEBUG`; `-ftrivial-auto-var-init=pattern` (not with MSan, which it would blind). |
| Release | `-D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection` (GCC/Clang, where supported). |

**`tools/check.sh` (single entry point; there is no CI to rely on):**
- `quick` — run before a task is marked done: GCC Debug (hardened STL) + ctest; Clang ASan+UBSan(+integer) + ctest; Clang TSan + ctest; replay of all corpora; 60 s of libFuzzer on each fuzz target the current branch touched (`git diff --name-only master` → target map in `tests/fuzz/targets.txt`).
- `full` — run before a phase ends: `quick` + MSan targets + valgrind memcheck of the GCC Debug test binaries (covers what MSan can't: everything linking protobuf) + 30 min per fuzz target (`-fork=$(nproc)`) + corpus coverage report (`llvm-cov`, ≥ 85 % line coverage of every parser file named in the target table) + Release build with hardening + `BAILEYS_SCTP_REFERENCE_TESTS=ON` + `BAILEYS_MLOW_RUST_REFERENCE=ON`.
- Exit code non-zero on any finding; the log names the configuration and the reproducer path. Crashes are minimised (`-minimize_crash=1`) and committed to `tests/fuzz/regressions/<name>/` together with the fix.

**Fuzz targets (each is created by the task that owns the code; this table is the contract):**

| Target | Owner | What / invariants beyond "no crash, no sanitizer report" |
|---|---|---|
| `fuzz_sctp_packet` | SCTP T2 | parse → build → parse is identity for every accepted packet; parser never reads past input |
| `fuzz_sctp_assoc` | SCTP T3–T4 | `FuzzedDataProvider` script of {inbound packet mutated from valid templates with vtag/CRC fixed up, time advance, send, resetStreams, shutdown, abort}; state transitions only along RFC 9260 Fig. 3; memory ≤ `Options` limits; every delivered message was sent |
| `fuzz_sctp_pair` | SCTP T5 | two associations over `VirtualNet` with fuzz-chosen loss/dup/reorder/MTU; reliable ordered data delivered exactly once, in order |
| `fuzz_dcep` | SCTP T7 | DCEP OPEN/ACK parsing and the channel state machine |
| `fuzz_rtp_unprotect` | VoIP T2 | header parse + WARP unprotect with fixed keys; a packet that fails the tag never changes ROC state |
| `fuzz_rtcp` | VoIP T3 | compound RTCP parse, SRTCP unprotect, `requestsKeyframe` |
| `fuzz_stun` | VoIP T4 | STUN parse, attribute walk, `bindingSuccessFor`, `classify` |
| `fuzz_call_stanza` | VoIP T6 | bytes → existing `binary::decode` → `findRelay`, `chooseEndpoint`, `parseVoipSettings`, `capabilityBit`, video-state parse (also fuzzes the existing WABinary decoder on the way; anything it finds there is fixed too) |
| `fuzz_opus_shape` | VoIP T8 | `opusPacketShape` agrees with libopus `opus_packet_get_nb_samples` on every input both accept (the differential whatsapp-rust ran on 80 captures) |
| `fuzz_call_engine` | VoIP T10 | `CallClient` on the fake socket fed a fuzz-chosen sequence of call stanzas from templates (offer/preaccept/accept/relaylatency/mute_v2/video/terminate/reject/ack/error-ack, random ids/attrs/order); `onEnd` fires at most once per call, no `Call` outlives `onEnd` + teardown, no thread left running |
| `fuzz_mlow_range` | MLow T4 | range decoder on arbitrary bytes and icdf tables |
| `fuzz_mlow_decode` | MLow T9 | decoder on arbitrary payload sequences with losses; output always finite and in [-1, 1] if Rust's is (pinned by the diff target) |
| `fuzz_mlow_encode` | MLow T9 | encoder on arbitrary float bit patterns (NaN, Inf, denormals) |
| `fuzz_mlow_diff_decode`, `fuzz_mlow_diff_encode` | MLow T9 | in-process differential: Rust harness also built as `staticlib` with a C ABI (`mlow_ref_decoder_new/decode/free`, `mlow_ref_encoder_new/encode/free`); any bit difference aborts |

- [ ] **Step 1: Failing tests** `SanitizerCanary.*` — one tiny executable per mode, registered with `WILL_FAIL`/`PASS_REGULAR_EXPRESSION` so the harness itself is proven: heap-buffer-overflow (ASan), signed overflow and float→int overflow (UBSan), unsigned wrap in a `src/voip`-flagged TU (integer), data race on a plain `int` from two `std::jthread`s (TSan), uninitialised read (MSan), and `fuzz_replay_canary` replaying a committed crash file that triggers a deliberate bug in `tests/fuzz/fuzz_canary.cpp`.
- [ ] **Step 2: Run** `tools/check.sh quick` — FAIL (script and options missing).
- [ ] **Step 3: Implement** the CMake modules (flags applied to `baileys-cpp`, tests, examples and the in-tree third-party targets: mbedTLS, Monocypher, yyjson, opus, IXWebSocket, so their code is instrumented too), the replay runner, `check.sh`.
- [ ] **Step 4: Run** `tools/check.sh quick` on the **current** master — canaries fire as expected and the existing test suite is clean under every mode. Every pre-existing finding is fixed in its own commit before VoIP work starts (or, if large, listed and agreed with the maintainer).
- [ ] **Step 5: Commit** `build: sanitizer modes, libFuzzer targets with corpus replay, tools/check.sh`.

## Phase A — pure protocol pieces (no network)

### Task 1: Crypto helpers + VoIP key schedule

**Files:** Modify `src/crypto/cipher.h/.cpp`; Create `src/voip/keys.h/.cpp`,
`tests/voip/test_voip_keys.cpp`, `tests/voip/vectors/{srtp_kats.json,SOURCE.md}`
(copy of meowcaller `srtp/testdata/kats.json`), `src/voip/LICENSE-THIRD-PARTY`.

**Interfaces — Produces:**
- `crypto::hmacSha1(const Bytes& key, std::initializer_list<std::span<const uint8_t>> parts) -> Bytes` (20 bytes)
- `namespace wa::voip`:
  - `struct SrtpKeys { std::array<uint8_t,16> cipherKey; std::array<uint8_t,14> salt; std::array<uint8_t,20> authKey; };`
  - `SrtpKeys deriveE2eSrtpKeys(std::span<const uint8_t> callKey, std::string_view participantId);` (labels 0/1/2; throws on < 32 bytes)
  - `SrtpKeys deriveE2eSrtcpKeys(std::span<const uint8_t> callKey, std::string_view participantId);` (labels 3/4/5)
  - `std::array<uint8_t,16> e2eRtpIv(const SrtpKeys&, uint32_t ssrc, uint32_t roc, uint16_t seq);`
  - `void cryptPayload(const SrtpKeys&, uint32_t ssrc, uint16_t seq, uint32_t roc, std::span<uint8_t> inOut);`
  - `std::array<uint8_t,4> warpTag(std::span<const uint8_t> authKey, std::span<const uint8_t> packet, uint32_t roc);`
  - `uint32_t deriveSsrc(std::string_view callId, std::string_view participantId, uint32_t slot);`
  - `std::array<uint32_t,9> deriveRelayStreamSsrcs(std::string_view callId, std::string_view participantId);`
  - `std::string participantId(std::string_view jid);` (port of `util.FormatParticipantID`)
  - constants `kSlotAudio=0, kSlotVideo=2, kSlotAppData=6`, `kRelayStreamSlots={0,1,4,2,3,5,7,8,6}`.

- [ ] **Step 1: Write failing tests** `VoipKeys.E2eSrtpMatchesKat` (self/peer `cipherKey/salt/authKey` vs `e2e_srtp.*` for `inputs.selfLid/peerLid`), `VoipKeys.RtpIvAndCipherMatchKat` (`rtpIv`, `cipher_out` for `inputs.ssrc/seq/roc/payload`), `VoipKeys.WarpTagMatchesKat` (`warp_mi_tag4`), `VoipKeys.SsrcMatchesKat` (`voip_crypto.ssrc_slot0/1` for `inputs.callId`), `VoipKeys.ShortCallKeyThrows`. Load JSON with yyjson.
- [ ] **Step 2: Run** `ctest -R VoipKeys` — FAIL (no such target).
- [ ] **Step 3: Implement.** The AES-CM PRF is AES-128-CTR over zeros with IV = salt‖00 00, label XOR'd into byte 7 (`srtp/e2e.go:aesCmKdf`). Use the existing `crypto::hkdf` / `crypto::aesCtr`.
- [ ] **Step 4: Run** — PASS. Also run the whole suite (`ctest`) — no regressions.
- [ ] **Step 5: Commit** `voip: E2E SRTP key schedule, WARP tag, SSRC derivation (ported from meowcaller)`.

### Task 2: RTP + ROC + WARP-protected media pipeline

**Files:** Create `src/voip/rtp.h/.cpp`, `tests/voip/test_voip_rtp.cpp`, vectors `rtp_kats.json`.

**Interfaces — Consumes:** Task 1. **Produces:**
- `struct RtpHeader { bool marker; uint8_t payloadType; uint16_t seq; uint32_t timestamp, ssrc; std::optional<uint16_t> extProfile; Bytes extData; };`
- `Bytes encodeRtpHeader(const RtpHeader&); std::optional<RtpHeader> parseRtpHeader(std::span<const uint8_t>); std::optional<size_t> rtpHeaderLength(std::span<const uint8_t>);`
- `class RtpStream { RtpStream(uint32_t ssrc, uint32_t samplesPerPacket); RtpHeader next(std::span<const uint8_t> payload, bool marker); };` (PT 120)
- `class SendRoc { uint32_t advance(uint16_t seq); }; class RecvRoc { uint32_t estimate(uint16_t seq) const; void commit(uint32_t roc, uint16_t seq); };`
- `class MediaPipeline { MediaPipeline(callKey, selfJid, peerJid, ssrc, samplesPerPacket); Bytes protectAudio(std::span<const uint8_t>); Bytes protectRtp(const RtpHeader&, std::span<const uint8_t>); std::optional<std::pair<RtpHeader,Bytes>> unprotect(std::span<const uint8_t>); void rekeyRecv(callKey, peerJid); SenderStats stats() const; };`

- [ ] **Step 1: Failing tests** `VoipRtp.SpeechHeaderMatchesKat` (`rtp.speechHeader16`), `VoipRtp.DtxHeaderMatchesKat` (`dtxHeader20`), `VoipRtp.ProtectUnprotectRoundTrip` (pipeline A self=X peer=Y, B self=Y peer=X), `VoipRtp.TamperedTagRejected`, `VoipRtp.RocSurvivesWrapAndReorder` (seq 65534, 65535, 0, 65533(late), 1 all unprotect OK).
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** from `rtp/rtp.go`, `session.go:MediaPipeline`, `srtp` ROC trackers. Commit the ROC only after the tag verifies.
- [ ] **Step 4: Run** — PASS.
- [ ] **Step 5: Commit** `voip: RTP, ROC tracking and WARP media pipeline`.

### Task 3: RTCP + SRTCP

**Files:** Create `src/voip/rtcp.h/.cpp`; tests in `test_voip_rtp.cpp`.

**Produces:** `buildSenderReportWithSdes(localSsrc, const SenderStats&, uint64_t nowMs, const std::array<uint8_t,kCnameLen>& cname, const ReceptionReport*, bool profileExt) -> Bytes`, `buildCompact208/209`, `buildPli(senderSsrc, mediaSsrc, profileExt)`, `class ReceptionStats { observe(ssrc, seq, ts, arrivalMs, clockRate); observeSenderReport(...); std::optional<ReceptionReport> report(nowMs); }`, `Bytes protectSrtcp(const SrtpKeys&, uint32_t senderSsrc, uint32_t index, std::span<const uint8_t>)`, `std::optional<Bytes> unprotectSrtcp(...)`, `bool requestsKeyframe(std::span<const uint8_t>, uint32_t localVideoSsrc)`.

- [ ] **Step 1: Failing tests** `VoipRtcp.Compact208/209MatchKat`, `VoipRtcp.SenderReportMatchesKat` (`rtcp.stats`, `rtcp.nowMs` → `rtcp.senderReport`), `VoipRtcp.SrtcpRoundTrip`, `VoipRtcp.PliRequestsKeyframe`.
- [ ] **Step 2–4:** run FAIL → port `rtp/rtcp.go`, `srtp/e2e.go:ProtectSrtcp` → run PASS.
- [ ] **Step 5: Commit** `voip: RTCP sender reports and SRTCP`.

### Task 4: STUN (allocate, ping, binding success, classify)

**Files:** Create `src/voip/stun.h/.cpp`, `tests/voip/test_voip_stun.cpp`, vectors `stun_kats.json`.

**Produces:** `Bytes buildWasmAllocate(const std::array<uint8_t,12>& tx, std::span<const uint8_t> relayToken, const std::array<uint8_t,6>& xorEndpoint, const std::array<uint32_t,9>& ssrcs, std::span<const uint8_t> integrityKey)`, `std::optional<std::array<uint8_t,6>> xorRelayEndpoint(uint32_t ipv4, uint16_t port)`, `std::array<uint8_t,20> buildPing(const std::array<uint8_t,12>& tx)` (type 0x0801), `std::optional<Bytes> bindingSuccessFor(std::span<const uint8_t> request, std::span<const uint8_t> integrityKey)`, `enum class PacketKind { Stun, Rtcp, Rtp, Other }; PacketKind classify(std::span<const uint8_t>)`, `bool isAllocateSuccess / isAllocateError / isPong`.

- [ ] **Step 1: Failing tests** `VoipStun.AllocateMatchesKat` (`stun.wasmAllocate` from `stun.tx/relayToken/xorEndpoint/miKey` and the SSRCs of `inputs`), `VoipStun.PingMatchesKat`, `VoipStun.XorEndpointMatchesKat`, `VoipStun.Crc32Fingerprint` (`crc32_abc`), `VoipStun.ClassifyVideoRtcpProfileBit` (first byte 0x91, PT 200 → Rtcp).
- [ ] **Step 2–4:** FAIL → port `stun/stun.go` (WASM path + binding success from `engine_media.go`) → PASS. Reuse the zlib-crc32 already linked; MESSAGE-INTEGRITY via `crypto::hmacSha1`.
- [ ] **Step 5: Commit** `voip: STUN allocate/ping for the WhatsApp relay`.

### Task 5: SCTP — separate plan

Executed as `2026-11-01-voip-sctp.md` (8 tasks: test infrastructure + usrsctp oracle, wire format +
CRC32C, setup/teardown, data transfer, congestion control, extensions, data channels + adapters,
performance vs usrsctp). Interface this plan consumes: `sctp::Association`,
`sctp::DataChannelMux` with a negotiated channel `{negotiatedId = 0, label = "pre-negotiated"}`.

### Task 6: Call stanza builders/parsers + generated vectors

**Files:** Create `src/voip/stanza.h/.cpp`, `tests/voip/test_voip_stanza.cpp`,
`tests/voip/gen/{go.mod,main.go}`, `tests/voip/vectors/signaling_vectors.json`.

**Produces:**
- Builders returning `binary::BinaryNode`: `buildOffer(const OfferParams&)`, `buildPreaccept(callId, to, creator, id, bool video)`, `buildAccept(const AcceptParams&)`, `buildRelayLatency(...)`, `buildTransport(...)`, `buildTerminate(callId, to, creator, std::optional<std::string> reason)`, `buildReject(...)`, `buildMuteV2(...)`, `buildVideoState(const VideoStateParams&)`, `buildTypedCallAck(const BinaryNode& call, std::string_view type)`.
- Parsers: `struct RelayEndpoint { uint32_t relayId, tokenId, authTokenId; std::string relayName; bool fna; uint32_t ipv4; uint16_t port; }; struct RelayData { Bytes key; std::vector<Bytes> tokens; std::vector<RelayEndpoint> endpoints; std::optional<std::string> peerJid; };`, `std::optional<RelayData> findRelay(const BinaryNode&)`, `const RelayEndpoint* chooseEndpoint(const RelayData&, bool inbound)`, `struct VoipSettings { bool useMlow = true; int frameMs = 0, targetBitrate = 0; bool present = false; }; VoipSettings parseVoipSettings(std::string_view json)`, `uint32_t decodeLatency(std::string_view)`, `std::string encodeLatency(uint32_t)`.
- Constants: `kCapabilityOffer = {01 05 f7 09 e0 bb 13}`, `kCapabilityPreaccept = {… bb 07}`, Opus variants with `capability[5] &= 0x7f` (`… 3b 13`, `… 3b 07`), `enum class CapabilityBit { Set, Clear, Unknown }; CapabilityBit capabilityBit(std::optional<uint32_t> ver, std::span<const uint8_t>, uint32_t index);` (port of whatsapp-rust `capability_bit`: absent node = Unknown, empty/invalid blob = Clear), `kOpusAcceptVoipSettings`. Video offer blob: meowcaller `… e0 fa 13` vs whatsapp-rust `… e0 bb 53` — decided in Task 12, audio tasks don't need it.

- [ ] **Step 1: Write the generator** `tests/voip/gen/main.go`: imports `github.com/purpshell/meowcaller/signaling` @ `c48c3e2`, builds every stanza with fixed inputs (call id `"00112233445566778899AABBCCDDEEFF"`, LIDs from `srtp_kats.json` inputs, 1 and 2 device keys, video on/off) and writes `{name, inputs, node}` with nodes as `{tag, attrs, content: hex|[children]}`. Commit the JSON output; Go is needed only to regenerate (`go run ./tests/voip/gen > tests/voip/vectors/signaling_vectors.json`).
- [ ] **Step 2: Failing tests** `VoipStanza.BuildersMatchMeowcaller` (each vector: build in C++, compare tag/attrs/child order/content), `VoipStanza.OfferChildOrder` (explicit order list from §1.1), `VoipStanza.RelayParseAndChooseFna` (inbound → FNA endpoint; outbound → non-FNA with `auth_token_id≠0`), `VoipStanza.VoipSettingsMlowDefault` (empty → mlow; `{"encode":{"use_mlow_codec_v1":"false"}}` → opus), `VoipStanza.LatencyRoundTrip` (`encodeLatency(37) == "33554469"`), `VoipStanza.CapabilityBitThreeStates` (absent → Unknown; `{}` → Clear; ver 0 → Clear; `…bb…` index 31 → Set; `…3b…` → Clear — the whatsapp-rust #1105 cases).
- [ ] **Step 3–4:** port `signaling/stanza.go`, `signaling/video.go`, `signaling/voipsettings.go`, relay parsing from `engine.go` → PASS. Check the new tokens exist in `binary/constants.cpp` dictionaries (no change needed if encoding falls back to raw strings).
- [ ] **Step 5: Commit** `voip: call stanza builders and parsers, pinned to meowcaller output`.

### Task 7: MLow — separate plan

Executed as `2026-11-01-voip-mlow.md` (10 tasks: fixtures + Rust harness, deterministic math,
build-time tables, range coder/framing, decoder parts, decoder, encoder parts, encoder,
differential fuzzing vs Rust, performance). Interface this plan consumes:
`mlow::Decoder::decode(payload, out) -> size_t`, `mlow::Encoder::encode(pcm, out) -> Result<size_t>`.

### Task 8: Audio codec layer (MLow | Opus) and negotiation

**Files:** Create `src/voip/codec.h/.cpp`, `tests/voip/test_voip_codec.cpp`.

**Interfaces — Consumes:** Task 7, libopus. **Produces:** `enum class AudioCodecPolicy { Auto, OpusOnly };` `enum class AudioCodec { Mlow, Opus };` `AudioCodec negotiate(AudioCodecPolicy, CapabilityBit peer);` `class AudioEncoder / AudioDecoder` (virtual `encode/decode` on 960-sample frames; Opus = libopus 16 kHz mono `OPUS_APPLICATION_VOIP`, 60 ms), `class InboundCodecProbe` (port of whatsapp-rust `codec_probe.rs` + `opus_packet.rs`: switch MLow → Opus after 3 consecutive packets whose RFC 6716 TOC duration equals the RTP step of 960; never on 10/20 ms; once per call).

- [ ] **Step 1: Failing tests** `VoipCodec.MutualAndGate` (Auto+Set → Mlow, Auto+Clear → Opus, Auto+Unknown → Mlow, OpusOnly+any → Opus), `VoipCodec.ProbePromotesDesktopOpus` (40 Opus SILK-WB 60 ms packets, TOC `0x58`, step 960 → Opus after the 3rd), `VoipCodec.ProbeNeverPromotesMlowAt20ms` (MLow-TOC packets at step 320 → stays Mlow), `VoipCodec.OpusRoundTrip` (tone through libopus, correlation ≥ 0.9), ports of the `codec_probe.rs` and `opus_packet.rs` unit tests one-for-one.
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5: Commit** `voip: MLow/Opus codec layer with WhatsApp capability negotiation`.

## Phase B — network and engine

### Task 9: UDP in the socket backends + DTLS client + RelayChannel

**Files:** Modify `src/net/sockets.h`, `src/net/sockets_{posix,win32,symbian}.cpp`, `tests/test_sockets.cpp`; Create `src/voip/dtls.h/.cpp`, `src/voip/relay.h/.cpp`.

**Produces:**
- `net::sock`: `Fd openUdp(Family) noexcept; long sendTo(Fd, const void*, size_t, const Address&) noexcept; long recvFrom(Fd, void*, size_t, Address* from) noexcept;` (non-blocking; `poll` already works on any Fd).
- `class DtlsClient { DtlsClient(sock::Fd udp, sock::Address peer); bool handshake(std::chrono::milliseconds timeout); long write(std::span<const uint8_t>); long read(std::span<uint8_t>); }` — mbedTLS `MBEDTLS_SSL_TRANSPORT_DATAGRAM`, self-signed ECDSA P-256 cert generated per call, `MBEDTLS_SSL_VERIFY_NONE`, timer via `mbedtls_timing_set_delay`-compatible callbacks on `steady_clock`.
- `class RelayChannel { static std::unique_ptr<RelayChannel> connect(sock::Address, std::chrono::milliseconds timeout); void send(std::span<const uint8_t>); std::optional<Bytes> recv(std::chrono::milliseconds wait); sock::Fd fd() const; }` (owns UDP + `DtlsClient` + `sctp::DtlsSctpTransport` with the negotiated channel 0).

- [ ] **Step 1: Failing tests** `Sockets.UdpLoopbackRoundTrip` (in the backend contract test, so custom backends must pass it), `VoipDtls.HandshakeAgainstMbedtlsServer` (in-test mbedTLS DTLS server on 127.0.0.1), `VoipRelay.DataChannelOverDtlsLoopback` (test server = mbedTLS DTLS + an `sctp::Association` in server role; send 10 messages both ways).
- [ ] **Step 2–4:** FAIL → implement → PASS on Linux; build the win32 backend with the MinGW toolchain used for the Windows port; symbian backend implements `RSocket::SendTo/RecvFrom` (compile-checked only; note it in the commit).
- [ ] **Step 5: Commit** `net: UDP in the socket backends` and `voip: DTLS + SCTP relay channel`.

### Task 10: Call signaling engine (`CallClient`, `Call`)

**Files:** Create `src/voip/call.h/.cpp`, `tests/voip/test_voip_call.cpp`; Modify `src/socket/messages_recv.h/.cpp`.

**Interfaces — Consumes:** Tasks 1, 6; socket APIs listed in §1.5. **Produces:**
- `MessagesRecvSocket::setCallInterceptor(std::function<bool(const BinaryNode&)>)` — called first in `handleCall`; `true` = handled including its ack, skip the generic ack. The `CallUpdate` event is still emitted.
- ```cpp
  enum class CallPhase { Calling, Ringing, Connecting, Active, Ended };
  class Call {  // shared_ptr, owned by CallClient while live
   public:
    const std::string& id() const; const std::string& peer() const; CallPhase phase() const;
    bool incoming() const; bool video() const;
    void answer(); void reject(); void hangup(); void setMuted(bool);
    void setSource(std::shared_ptr<AudioSource>); void setSink(std::shared_ptr<AudioSink>);
    std::function<void(CallPhase)> onPhase; std::function<void(const std::string& reason)> onEnd;
    std::function<void(bool muted)> onPeerMute;
  };
  class CallClient {
   public:
    explicit CallClient(socket::WASocketFull& sock);  // registers handlers; construct before connect()
    ~CallClient();                                   // hangs up live calls, joins media threads
    std::shared_ptr<Call> call(const std::string& target, bool video = false);  // phone, PN jid or LID
    std::function<void(std::shared_ptr<Call>)> onIncomingCall;
  };
  ```

Codec: the offer/preaccept/accept capability follows `AudioCodecPolicy`; an Opus accept carries `kOpusAcceptVoipSettings`; the peer's `<capability>` from preaccept/accept is fed to `negotiate()` before media starts. Flow exactly as §1.1 (incoming: decrypt → preaccept eagerly → relaylatency echo → accept on
first `mute_v2`, with a 3 s fallback after `answer()` — our addition, upstream waits indefinitely; outgoing: devices → per-device encrypt →
offer → relay from `<ack class=call>` → re-key on `accept.from`). Media start is a
`std::function` seam (`startMedia`) so this task is testable without Task 11.

- [ ] **Step 1: Failing tests** against `tests/fake_wa_server.h` (extend it to capture sent `<call>` nodes and inject server nodes): `VoipCall.OutgoingOfferShape` (offer matches `signaling_vectors.json` modulo ids/ciphertext; one `<enc>` per USync device; `device-identity` iff a pkmsg), `VoipCall.IncomingPreacceptsImmediately`, `VoipCall.AcceptWaitsForMuteV2`, `VoipCall.AcceptFallbackWithoutMuteV2` (Review Focus 1), `VoipCall.RelayFromCallAckStartsMedia`, `VoipCall.RekeysReceiveOnAcceptFromOtherDevice` (Review Focus 2), `VoipCall.EndedOfferIgnored` (`is_call_ended=1`), `VoipCall.ServerErrorAckEndsCall` (`<ack class=call error=439>` → `onEnd("server:439")`), `VoipCall.VideoStanzaGetsTypedAck`, `VoipCall.CallbacksNeverRunAfterDestruction` (ASan use-after-free guard: destroy `CallClient` from inside `onEnd`), `VoipCall.OpusAcceptCarriesVoipSettings`, `VoipCall.PeerCapabilityClearSwitchesToOpus`, `VoipCall.TwoClientsDecryptCallKey` (two C++ clients through the fake server: callee recovers the caller's 32-byte key).
- [ ] **Step 2–4:** FAIL → port `engine.go` (minus groups/video transitions) → PASS.
- [ ] **Step 5: Commit** `voip: call signaling engine on top of the socket`.

### Task 11: Media loop + audio I/O + example

**Files:** Create `src/voip/media.h/.cpp`, `src/voip/audio_io.h/.cpp`, `examples/call_bot.cpp`; Modify `CMakeLists.txt`, `examples/CMakeLists.txt`, `README.md`.

**Produces:**
- `struct AudioSource { virtual ~AudioSource() = default; virtual bool read(std::span<float,960> out) = 0; /* false = finished */ };`
  `struct AudioSink { virtual ~AudioSink() = default; virtual void write(std::span<const float,960>) = 0; };`
  `std::shared_ptr<AudioSource> wavSource(const std::filesystem::path&);` (16 kHz mono s16 only; throws otherwise)
  `std::shared_ptr<AudioSink> wavRecorder(const std::filesystem::path&); std::shared_ptr<AudioSink> pcmSink(std::function<void(std::span<const float>)>);`
- `void runMedia(MediaParams, std::stop_token)` used by `Call` through the Task 10 seam; one `std::jthread` per call.

Loop (port of `engine_media.go:runMedia`, 1:1 audio only): choose endpoint → `RelayChannel::connect` (12 s timeout → end `"relay_timeout"`) → allocate + ping at t0 → every 1 s allocate + ping → every 60 ms encode source frame (silence when none) with the negotiated `AudioEncoder` → `protectAudio` → send → every 1.5 s SR+SDES via SRTCP → receive: STUN binding request → binding success; RTP → `unprotect` → `InboundCodecProbe` → negotiated `AudioDecoder` → playout buffer (2-frame prefill, port of `audio_playout.go`) → sink; first authenticated inbound RTP → `CallPhase::Active`.

- [ ] **Step 1: Failing tests** `VoipMedia.LoopbackRelayCallExchangesAudio` (in-test fake relay = Task 9 server + allocate-success + forwarding between two `runMedia` instances keyed X→Y / Y→X; a 440 Hz tone arrives with correlation ≥ 0.8), `VoipMedia.RelaySilentEndsCall` (Review Focus 3, timeout shortened via `MediaParams`), `VoipMedia.DestroyDuringActiveCallJoins` (Review Focus 4), `VoipMedia.AnswersBindingRequests`, `AudioIo.WavRoundTrip`, and TSan stress tests (1 000 iterations each, run in the TSan configuration): `VoipTsan.HangupDuringMediaStartup` (user hangs up while the media thread is connecting), `VoipTsan.DestroyClientWhileWorkerDeliversTerminate` (worker thread handles `<terminate>` while a third thread destroys `CallClient`), `VoipTsan.SwapSinkDuringPlayback` (`setSink`/`setSource` from the user thread while the media thread writes frames).
- [ ] **Step 2–4:** FAIL → implement → PASS.
- [ ] **Step 5: Manual live check (maintainer, `WA_INTEGRATION=1`):** `call_bot answer hello.wav` — phone calls the bot, hears the WAV, `caller.wav` contains the phone's voice — once with `Auto` (MLow on current Android/iPhone) and once with `OpusOnly`; also a WhatsApp Desktop peer; `call_bot dial +<own second number>` — same in reverse. Record results in the commit message.
- [ ] **Step 6: Commit** `voip: media loop, WAV I/O and examples/call_bot` and the README "Calls (VoIP)" section with credits + `LICENSE-THIRD-PARTY` link.

## Phase C — after 1:1 audio works live (each gets its own detailed plan)

### Task 12: Video (1:1)
**Done** — designed in `docs/superpowers/specs/2026-11-02-voip-video-design.md`, executed as `docs/superpowers/plans/2026-11-02-voip-video.md` (live check pending). The original notes:
Port `rtp/h264.go` (FU-A/STAP-A, access-unit assembler), the PT 97 video stream with
the WhatsApp extension (orientation), `<video state>` transitions from `engine.go`
(`transitionVideo`, `onVideoStanza`), PLI-gated keyframe recovery (whatsapp-rust PR
#1024 behaviour). API: `Call::sendVideo(annexB, duration)`, `setVideoSink`,
`startVideo/acceptVideo/stopVideo`, `onVideoState`. Codec-neutral (caller supplies
H.264). Vectors: `rtp_kats.json:androidVideoHeader28`, meowcaller `rtp/h264_test.go`.

### Task 13: Reactions (app-data stream) and group calls (experimental)
App-data slot 6 reactions (`appdata.go`); then group calls: `signaling/group.go`,
`engine_group_*.go`, `group_media_receive.go`, `group_audio_mixer.go`, keygen-v2
`enc_rekey` epochs (`datasheets/group-media-key-epoch.md`), relay forwarding header
(`relay/group_forwarding.go`). Upstream marks most of this "live E2E pending" — port only
after meowcaller validates it.

---

## Self-review notes

- Spec coverage: §1.1 signaling → Tasks 6, 10; §1.2 transport → 4, 5 (SCTP plan), 9, 11; §1.3
  crypto → 1, 2, 3; §1.4 codec → 7 (MLow plan), 8; §1.5 integration → 10; §2 authorship →
  Task 1 (LICENSE-THIRD-PARTY), headers rule, Task 11 README.
- Runtime safety: Task 0 builds the harness; each fuzz target in its table is owned by exactly one task; TSan stress tests sit in Tasks 10–11 (VoIP) and SCTP Task 7 (adapters) — the only places with threads.
- Order: Task 0 first. Tasks 1–4, 6 and the SCTP plan have no dependency on MLow; the MLow plan runs in
  parallel. Task 8 needs MLow Task 6+8 (decoder/encoder); until then Task 11's loopback test
  runs with `OpusOnly`.
