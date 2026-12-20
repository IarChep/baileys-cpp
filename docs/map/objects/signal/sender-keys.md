---
type: object
cluster: signal
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/signal/group/group_cipher.h
description: Group messaging - sender keys, distribution messages, GroupCipher
---

# sender-keys

Port of Baileys `Signal/Group/*`: a sender's chain key is distributed once to each group
member (inside a 1:1 Signal message) and group messages are encrypted once with it.

## Why this shape

One ciphertext per group message instead of one per member device; the 1:1 sessions only
carry the distribution message, and `sender-key-memory` records who already has it so it
is sent once per member device.

## Shape

- `SenderKeyName` (`<group>::<sender>::<device>`): `src/signal/group/group_cipher.h:11`
- `SenderKeyStore`: `src/signal/group/group_cipher.h:21`
- `SenderKeyMessage` (version, proto, XEdDSA signature), `SenderKeyDistributionMessage`: `src/signal/group/group_cipher.h:28`, `src/signal/group/group_cipher.h:53`
- `GroupCipher`, `GroupSessionBuilder`: `src/signal/group/group_cipher.h:71`, `src/signal/group/group_cipher.h:83`
- State and record: `src/signal/group/sender_key_state.h:52`, `src/signal/group/sender_key_state.h:73`

## Connected to

- **owns:** sender key records (through the store)
- **owned-by:** [signal-repository](signal-repository.md)
- **joins:** [key-store](../auth/key-store.md) (`sender-key`, `sender-key-memory`), [messages-send-socket](../messages/messages-send-socket.md) (group fan-out)
- **looks-like-but-is-not:** [signal-session](signal-session.md)

## If you change this

- **Hits:** `tests/test_signal.cpp` group cases; e2e group send/receive; the stored `sender-key` JSON (Baileys-compatible)
- **Does not hit:** newsletters (plaintext, [newsletter-socket](../social/newsletter-socket.md))

## Surfaces

| Surface | Role |
|---|---|
| `SignalRepository` | sole caller |

## See

- Source: `src/signal/group/group_cipher.h`, `src/signal/group/sender_key_state.h`
