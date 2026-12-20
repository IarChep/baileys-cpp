---
type: object
cluster: voip
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/voip/rtp.h
description: RTP with WhatsApp's extension, RTCP, and the E2E SRTP key schedule
---

# srtp-rtp

RTP with WhatsApp's 0xdebe extension, RTCP (compact reports, SR with WhatsApp's CNAME, PLI,
keyframe requests), SRTP/SRTCP, and the key schedule that turns the call key into
per-participant SRTP keys. Ports of meowcaller and whatsapp-rust.

## Why this shape

WhatsApp's media is end-to-end encrypted with keys derived per participant and per stream
slot from the call key, in libsrtp's AES_CM_128_HMAC_SHA1 layout; the relay only forwards.
Payload types and the extension match what Android/iOS peers expect, or they drop media.

## Shape

- RTP header and payload types: `src/voip/rtp.h:2`, `src/voip/rtp.h:24`, `src/voip/rtp.h:34`, `src/voip/rtp.h:47`
- RTCP: `src/voip/rtcp.h:2`, `src/voip/rtcp.h:27`
- `SrtpKeys`, IV, auth tag, slots, HKDF: `src/voip/keys.h:18`, `src/voip/keys.h:31`, `src/voip/keys.h:39`, `src/voip/keys.h:44`, `src/voip/keys.h:49`

## Connected to

- **owns:** nothing
- **owned-by:** [media-loop](media-loop.md)
- **joins:** [crypto](../core/crypto.md), [call-engine](call-engine.md) (call key), [audio-codecs](audio-codecs.md), [h264-video](h264-video.md)
- **looks-like-but-is-not:** [media](../messages/media.md) encryption (CBC+HMAC for files)

## If you change this

- **Hits:** `voip_keys`, `voip_rtp`, `voip_rtcp` tests; fuzz `fuzz_rtp_unprotect`, `fuzz_rtcp`
- **Does not hit:** signaling

## Surfaces

| Surface | Role |
|---|---|
| media thread | sole user |

## See

- Source: `src/voip/rtp.h`, `src/voip/rtcp.h`, `src/voip/keys.h`
