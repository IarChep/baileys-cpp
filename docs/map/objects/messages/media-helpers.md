---
type: object
cluster: messages
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: src/utils/link_preview.h
description: Link previews, image/video thumbnails, profile pictures, audio duration and waveform
---

# media-helpers

What Baileys gets from `link-preview-js`, `jimp`/`sharp` and `ffmpeg`: link previews,
JPEG thumbnails, profile pictures, voice-note duration and waveform, video thumbnails through
pluggable backends.

## Why this shape

No dependency on Node libraries: images via bundled decoders, Opus optional
(`BAILEYS_WITH_OPUS`), video thumbnails through a `VideoThumbnailer` chain (Media
Foundation, GStreamer when built, the `ffmpeg` executable) so each platform uses what it has.
Link previews refuse private hosts unless allowed (SSRF).

## Shape

- `UrlInfoOptions`, `parseLinkPreviewHtml`, `isValidPreviewUrl`, `getUrlInfo`: `src/utils/link_preview.h:15`, `src/utils/link_preview.h:39`, `src/utils/link_preview.h:43`, `src/utils/link_preview.h:51`
- Image thumbs and profile pictures: `src/utils/image.h:17`, `src/utils/image.h:27`
- Audio duration and waveform: `src/utils/audio.h:11`, `src/utils/audio.h:16`
- `VideoThumbnailer` and the default chain: `src/utils/video_thumbnail.h:34`, `src/utils/video_thumbnail.h:71`
- Build switches: `cmake/BaileysConfig.cmake:23`, `cmake/BaileysConfig.cmake:24`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [message-generation](message-generation.md), [http-client](../net/http-client.md), [config](../connection/config.md) (`linkPreviews`, `videoThumbnailer`)
- **looks-like-but-is-not:** [audio-codecs](../voip/audio-codecs.md) (call audio, not voice notes)

## If you change this

- **Hits:** `tests/test_media.cpp`; `cmake-options` builds with/without Opus and GStreamer
- **Does not hit:** [media](media.md) encryption

## Surfaces

| Surface | Role |
|---|---|
| apps | `Config::linkPreviews`, `Config::videoThumbnailer` |

## See

- Source: `src/utils/link_preview.h`, `src/utils/image.h`, `src/utils/audio.h`, `src/utils/video_thumbnail.h`
