---
type: process
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
description: Encrypt and upload, or download and decrypt, media
consumes:
  - ../objects/messages/media.md
  - ../objects/net/http-client.md
produces:
  - ../objects/messages/wamessage.md
---

# transfer-media

Media bytes go to the CDN encrypted, or come back and are decrypted and verified.

## Input → Movement → Output

Input: a `MediaInput` (bytes, file, URL) or a received media message. Movement: upload derives keys from a random media key, encrypts (AES-CBC + HMAC), and posts to a media host from `media_conn`; download fetches the direct path, verifies the MAC and decrypts, asking the phone to re-upload when the URL has expired. Output: a media message with URL, key and hashes, or plaintext bytes.

## Why this shape

The key travels only inside the Signal-encrypted message, so the CDN never sees plaintext; the MAC is checked before plaintext is used. Socket defaults (`fetchAgent`, `ipFamily`, `addressCache`) are filled in when callers leave them unset, so media follows the same network rules as the WebSocket.

## Steps

1. Prepare and encrypt: `src/utils/messages.h:214`, `src/utils/media.h:78`.
2. Upload: `refreshMediaConn`, `waUploadToServer`: `src/socket/messages_send.h:101`, `src/socket/messages_send.cpp:793`.
3. Download: `src/utils/media.h:153`, `src/utils/media.h:182`.
4. Expired URL: `updateMediaMessage` and media retry: `src/socket/messages_send.h:108`, `src/utils/media.h:193`.

## If you change this

- **Hits:** media e2e; `tests/test_media.cpp`; `examples/media_downloader.cpp`, `examples/old_media.cpp`
- **Does not hit:** call media

## Surfaces

| Surface | Role |
|---|---|
| apps | `downloadMediaMessage`, `updateMediaMessage`, media content in `sendMessage` |

## See

- Objects: [media](../objects/messages/media.md), [media-helpers](../objects/messages/media-helpers.md), [http-client](../objects/net/http-client.md), [messages-send-socket](../objects/messages/messages-send-socket.md)
- Source: `src/utils/media.cpp`
