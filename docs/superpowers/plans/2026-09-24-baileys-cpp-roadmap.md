# baileys-cpp roadmap: from M1 to the full Baileys surface

Reference: Baileys `master` @ `0af2386` (v7.0.0-rc14+). Baileys builds its socket
in layers (`makeSocket` → `makeChatsSocket` → `makeGroupsSocket` →
`makeNewsletterSocket` → `makeMessagesSocket` → `makeMessagesRecvSocket` →
`makeBusinessSocket` → `makeCommunitiesSocket`). We port the same layers in the
order they depend on each other. Each milestone ships as working, tested
commits.

| # | Milestone | Baileys sources | Status |
|---|---|---|---|
| M1 | Connect, Noise, QR pairing, relogin | `Socket/socket.ts` (connect part), `Utils/noise-handler.ts`, `validate-connection.ts`, `WABinary` | done |
| S | Signal protocol in C++ | libsignal-node, `Signal/Group` | done |
| M2a | Socket core: worker thread, `query()`, events, Baileys-compatible key store + auth folder, pre-key upload | `Socket/socket.ts`, `Utils/auth-utils.ts`, `use-multi-file-auth-state.ts`, `Utils/signal.ts`, `Types/Auth.ts`, `Types/Events.ts` | done |
| M2b | USync (devices, contacts, LID), `onWhatsApp`, LID mapping, Signal repository (sessions from bundles) | `WAUSync/*`, `Signal/libsignal.ts`, `Signal/lid-mapping.ts` | done |
| M2c | Receiving messages: decrypt, acks/receipts, retries, notifications | `Socket/messages-recv.ts`, `Utils/decode-wa-message.ts`, `message-retry-manager.ts`, `process-message.ts` | done |
| M2d | Sending messages: relay to devices/groups, message content builders, read receipts | `Socket/messages-send.ts`, `Utils/messages.ts` | done (media content: M3) |
| M3 | Media: media conn, encrypt/upload/download, media messages | `Utils/messages-media.ts` | done (no thumbnail/duration/waveform generation) |
| M4 | Chats: history sync, app-state sync (LTHash), chat modify, presence, profile, privacy, blocklist | `Socket/chats.ts`, `Utils/chat-utils.ts`, `history.ts`, `lt-hash.ts`, `sync-action-utils.ts` | done (profile pictures are not resized: pass a 640x640 JPEG) |
| M5 | Groups and communities | `Socket/groups.ts`, `Socket/communities.ts` | done |
| M6 | Newsletters (channels), MEX GraphQL queries | `Socket/newsletter.ts`, `Socket/mex.ts` | done (picture updates take a ready JPEG; untyped results are JSON text) |
| M7 | Business, calls, bots, pairing code, remaining utilities | `Socket/business.ts`, `Utils/business.ts`, the remainder of `socket.ts` | done (see README "Not ported") |

## Testing approach

WhatsApp itself cannot be reached from CI. Each milestone is covered by three
kinds of tests:

1. Unit tests on byte-exact vectors produced by the Baileys JS code in
   `tests/interop` (node builders, encryption, app-state patches, and so on).
2. The fake WA server (`tests/test_e2e.cpp`), extended per milestone: USync,
   pre-key bundles, message routing between two C++ clients, app-state
   patches.
3. A manual run against real WhatsApp by the maintainer
   (`WA_INTEGRATION=1`).

## Notes on the C++ shape

- Layers are a class chain (`WASocket` → `ChatsSocket` → `GroupsSocket` →
  `NewsletterSocket` → `MessagesSendSocket` → `MessagesRecvSocket` →
  `BusinessSocket` → `CommunitiesSocket`);
  `makeWASocket()` returns the top one. Each layer's
  destructor calls `shutdown()` first, so no handler runs against a
  half-destroyed object.
- Every stanza handler and listener runs on the socket's worker thread, which
  gives the ordering Baileys gets from its mutexes (message, receipt,
  notification) and its offline-node queue. `schedule()` replaces
  `setTimeout` (placeholder resends, phone requests, tc-token index saves).
- Baileys' event buffer is ported (`utils/event_buffer`, behind `sock.ev`):
  from connect until the offline backlog is handled, while awaiting and
  running the initial sync, around each live stanza and inside the buffered
  functions (`upsertMessage`, `resyncAppState`, invite acceptance), events are
  merged and released together; `sock.eventBuffer().process(handler)` gets
  each consolidated batch.
- The sync state machine (`ChatsSocket::syncState()`: Connecting →
  AwaitingInitialSync → Syncing → Online) and its timers (20 s initial-sync
  wait, 120 s history "paused") follow `chats.ts`.
- Media is held in memory for upload (IXWebSocket's HTTP client posts a
  string); downloads stream through `MediaDecryptor` to a sink. Images are
  processed with stb (thumbnails, profile pictures) instead of sharp/jimp,
  voice notes decoded with libopus for their waveform; video thumbnails
  (ffmpeg) are not generated.
- Link previews port link-preview-js' parsing; they are off by default
  (`Config::linkPreviews`), as in Baileys without the optional dependency.
- The chain ends like Baileys': `MessagesRecvSocket` → `BusinessSocket` →
  `CommunitiesSocket` (what `makeWASocket()` returns).
