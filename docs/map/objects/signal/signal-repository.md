---
type: object
cluster: signal
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/signal/repository.h
description: SignalRepository - the JID-keyed Signal API the socket uses; replaceable via Config
---

# signal-repository

`signal::SignalRepository`: port of Baileys `Signal/libsignal.ts` (`makeLibSignalRepository`),
the socket-facing Signal API keyed by JIDs: encrypt/decrypt 1:1 and group messages, inject
sessions from bundles, migrate PN sessions to LID.

## Why this shape

The socket thinks in JIDs, libsignal in protocol addresses; this is the one place that maps
them, and it stores sessions under the LID address whenever a PN->LID mapping is known (what
WhatsApp does now). Methods are virtual so `Config::makeSignalRepository` can wrap or
replace them, as Baileys allows.

## Shape

- Port note, LID-first storage: `src/signal/repository.h:17`; `jidToSignalProtocolAddress`: `src/signal/repository.h:22`
- `SignalRepository`: `src/signal/repository.h:28`
- 1:1: `decryptMessage` (pkmsg / msg) `src/signal/repository.h:40`, `encryptMessage` `src/signal/repository.h:45`
- Groups: `encryptGroupMessage` .. `hasSenderKey`: `src/signal/repository.h:51`
- `injectE2ESession`: `src/signal/repository.h:61`; `validateSession`, `deleteSession`: `src/signal/repository.h:72`
- `migrateSession` PN -> LID: `src/signal/repository.h:78`; `lidMapping()`: `src/signal/repository.h:81`
- Bundles from `encrypt/get` and retry receipts: `src/signal/repository.h:97`, `src/signal/repository.h:100`
- Built by the socket (or by `Config::makeSignalRepository`): `src/socket/socket.cpp:89`

## Connected to

- **owns:** [lid-mapping](lid-mapping.md) store
- **owned-by:** [wasocket](../connection/wasocket.md) (`signalRepository_`)
- **joins:** [signal-session](signal-session.md), [sender-keys](sender-keys.md), [key-store](../auth/key-store.md), [messages-send-socket](../messages/messages-send-socket.md), [messages-recv-socket](../messages/messages-recv-socket.md)
- **looks-like-but-is-not:** call encryption ([srtp-rtp](../voip/srtp-rtp.md)); the call key travels as a Signal-encrypted message, but media keys are SRTP

## If you change this

- **Hits:** `tests/test_repository.cpp`; every send and receive; apps that subclass it via `Config::makeSignalRepository`
- **Does not hit:** [binary-codec](../binary/binary-codec.md)

## Surfaces

| Surface | Role |
|---|---|
| send/receive layers | callers |
| apps | `Config::makeSignalRepository` |

## See

- Source: `src/signal/repository.h`
