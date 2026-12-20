---
type: object
cluster: build
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: tests/fuzz/targets.txt
description: libFuzzer targets (VoIP, SCTP, MLow, RTP/RTCP, STUN, H.264), corpora, regressions
---

# fuzz-targets

`tests/fuzz/`: libFuzzer targets for the parsers that see network input in calls, each with
a corpus, a dictionary where useful, and regression inputs replayed by ctest.

## Why this shape

`targets.txt` maps each target to the source prefixes it owns, so `check.sh quick` fuzzes
only what a branch touched and `full` reports coverage per owned file. Corpora are replayed
in every ctest run, so a fixed crash stays fixed without a fuzzer.

## Shape

- Target -> owned sources: `tests/fuzz/targets.txt:1`
- Targets: `tests/fuzz/fuzz_*.cpp` (call engine and stanzas, DCEP, H.264, MLow decode/encode/range, RTCP, RTP unprotect, SCTP assoc/packet/pair, STUN, codec, a canary)
- Build rules: `cmake/BaileysTargets.cmake:83`; libFuzzer coverage goes on our code only (`baileys_target(... FUZZ_COVERAGE)`, `cmake/BaileysInstrument.cmake:61`), never `third_party/`: instrumented mbedTLS made PBKDF2 3.5x slower
- Corpora, dictionaries, regressions: `tests/fuzz/corpus`, `tests/fuzz/dict`, `tests/fuzz/regressions`

## Connected to

- **owns:** corpora
- **owned-by:** none
- **joins:** [check-script](check-script.md), [sctp-stack](../voip/sctp-stack.md), [call-engine](../voip/call-engine.md), [audio-codecs](../voip/audio-codecs.md), [srtp-rtp](../voip/srtp-rtp.md), [h264-video](../voip/h264-video.md), [relay-link](../voip/relay-link.md)
- **looks-like-but-is-not:** coverage of the messaging side: there is no target for [binary-codec](../binary/binary-codec.md), [noise-handler](../connection/noise-handler.md) or Signal decryption

## If you change this

- **Hits:** `check.sh` target selection; corpus replay in ctest
- **Does not hit:** release builds

## Surfaces

| Surface | Role |
|---|---|
| `check.sh` | runs them |

## See

- Source: `tests/fuzz/README.md`, `tests/fuzz/targets.txt`
