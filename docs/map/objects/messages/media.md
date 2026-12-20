---
type: object
cluster: messages
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/utils/media.h
description: Media keys, encryption, upload/download, media retry (messages-media.ts)
---

# media

Port of Baileys `Utils/messages-media.ts`: media keys (HKDF per type), AES-CBC + HMAC
encryption, download from `mmg.whatsapp.net` paths, and media retry when a URL expired.

## Why this shape

Media is encrypted once with a random key that travels inside the Signal-encrypted message;
the CDN only sees ciphertext. Downloads stream and verify the MAC, so large files do not need
to fit in memory. HTTP goes through [http-client](../net/http-client.md) with the socket's
`Config` settings filled in when the caller leaves them unset.

## Shape

- `hkdfInfoKey`, `mediaPath`, `MediaKeys`, `getMediaKeys`: `src/utils/media.h:29`, `src/utils/media.h:33`
- `MediaInput` (bytes, file, URL), `readMediaInput`: `src/utils/media.h:41`, `src/utils/media.h:64`
- `encryptMedia`: `src/utils/media.h:78`
- `MediaDownloadOptions`, `downloadContentFromMessage`, `downloadMediaMessage`: `src/utils/media.h:119`, `src/utils/media.h:153`, `src/utils/media.h:182`
- Media retry request / notification: `src/utils/media.h:193`, `src/utils/media.h:202`
- Upload on the socket: `src/socket/messages_send.cpp:793`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [crypto](../core/crypto.md), [http-client](../net/http-client.md), [messages-send-socket](messages-send-socket.md), [message-generation](message-generation.md), [history-sync](history-sync.md) (history blobs are media)
- **looks-like-but-is-not:** [media-helpers](media-helpers.md) (thumbnails, previews)

## If you change this

- **Hits:** `tests/test_media.cpp`; media e2e; `examples/media_echo.cpp`; [transfer-media](../../processes/transfer-media.md)
- **Does not hit:** call media ([srtp-rtp](../voip/srtp-rtp.md))

## Surfaces

| Surface | Role |
|---|---|
| apps | `downloadMediaMessage`, `Config::mediaCache` |

## See

- Source: `src/utils/media.h`, `src/utils/media.cpp`
