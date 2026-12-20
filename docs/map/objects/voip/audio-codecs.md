---
type: object
cluster: voip
universe: live
status: verified
verified: 2026-12-20 @ 1bab8f1
entity: src/voip/codec.h
description: Call audio - own MLow encoder/decoder and Opus, 60 ms frames, negotiation
---

# audio-codecs

The call's audio codec: MLow (WhatsApp's own codec, ported in `src/voip/mlow` as the
`baileys_mlow` library) or standard Opus (libopus), chosen by mutual capability.

## Why this shape

Android peers default to MLow and fall back to Opus only when told, so both are needed.
MLow is ported bit-exact against a Rust reference, with its float behaviour audited under
sanitizers (`src/voip/mlow/FLOAT_AUDIT.md`).

## Shape

- Policy and negotiation: `src/voip/codec.h:20`, `src/voip/codec.h:23`, `src/voip/codec.h:25`
- `AudioEncoder`, `AudioDecoder`: `src/voip/codec.h:27`, `src/voip/codec.h:35`
- MLow `Encoder` / `Decoder`: `src/voip/mlow/encoder.h:29`, `src/voip/mlow/decoder.h:27`
- Build: `CMakeLists.txt:114`; tests `tests/voip/mlow/CMakeLists.txt:17`

## Connected to

- **owns:** nothing
- **owned-by:** [media-loop](media-loop.md)
- **joins:** [srtp-rtp](srtp-rtp.md) (payload types), [call-engine](call-engine.md) (capability in the offer)
- **looks-like-but-is-not:** [media-helpers](../messages/media-helpers.md) Opus (voice-note waveform only)

## If you change this

- **Hits:** `mlow_tests`, `voip_codec`; fuzz `fuzz_mlow_decode`, `fuzz_mlow_encode`, `fuzz_mlow_range`, `fuzz_voip_codec`; audio with Android peers
- **Does not hit:** video

## Surfaces

| Surface | Role |
|---|---|
| `OfferCallOptions` | codec policy |

## See

- Source: `src/voip/codec.h`, `src/voip/mlow/`
