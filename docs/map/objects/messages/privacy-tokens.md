---
type: object
cluster: messages
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: src/utils/tc_token.h
description: Trusted-contact privacy tokens (tctoken) - storage, expiry, attachment to 1:1 messages
---

# privacy-tokens

Port of Baileys `Utils/tc-token-utils.ts`: trusted-contact tokens that WhatsApp expects on
1:1 messages to some users, stored under `tctoken` and refreshed when old.

## Why this shape

The server issues a token per contact; sending without a valid one may be rejected for
privacy-restricted users. Tokens are kept per LID (resolved through the mapping) with an index
entry so expired ones can be pruned.

## Shape

- `TcTokenEntry` and its JSON: `src/utils/tc_token.h:17`, `src/utils/tc_token.h:23`
- Index: `src/utils/tc_token.h:26`; expiry: `src/utils/tc_token.h:31`; `resolveTcTokenJid`: `src/utils/tc_token.h:35`
- Attached on send when the server prop allows: `src/socket/messages_send.cpp:597`

## Connected to

- **owns:** nothing
- **owned-by:** none
- **joins:** [key-store](../auth/key-store.md) (`tctoken`), [lid-mapping](../signal/lid-mapping.md), [messages-send-socket](messages-send-socket.md)
- **looks-like-but-is-not:** pairing tokens or `routingInfo` ([auth-creds](../auth/auth-creds.md))

## If you change this

- **Hits:** 1:1 send e2e with tokens; stored `tctoken` JSON (Baileys-compatible)
- **Does not hit:** group sends

## Surfaces

| Surface | Role |
|---|---|
| send layer | caller |

## See

- Source: `src/utils/tc_token.h`
