---
type: object
cluster: auth
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: src/auth/keys.h
description: SignalKeyStore - typed key data in Baileys' JSON; memory, file, cacheable and transactional stores
---

# key-store

`auth::SignalKeyStore` and its implementations: Baileys' `SignalKeyStore`, holding pre-keys,
sessions, sender keys, app-state keys, LID mappings, device lists and tc-tokens as JSON text
by type and id.

## Why this shape

Values are stored in exactly Baileys' shapes so auth folders are interchangeable. Decrypting a
batch must see its own writes and commit once, so `TransactionalKeyStore` buffers writes in a
transaction (Baileys `addTransactionCapability`), serialized per key and joined when nested.

## Shape

- Key types (`pre-key`, `session`, `sender-key`, `lid-mapping`, `device-list`, `tctoken`, ...): `src/auth/keys.h:25`
- `SignalKeyStore` interface: `src/auth/keys.h:43`
- `MemoryKeyStore` `src/auth/keys.h:55`; `FileKeyStore` (one file per key, atomic, 0600) `src/auth/keys.h:74`
- `CacheableKeyStore` (5 min cache, `makeCacheableSignalKeyStore`): `src/auth/keys.h:89`
- `TransactionalKeyStore` and `transaction(work, key)`: `src/auth/keys.h:106`, `src/auth/keys.h:124`
- Atomic write helper: `src/auth/keys.h:181`

## Connected to

- **owns:** stored key data
- **owned-by:** [auth-state](auth-state.md)
- **joins:** [signal-repository](../signal/signal-repository.md), [prekeys](prekeys.md), [lid-mapping](../signal/lid-mapping.md), [app-state-sync](../appstate/app-state-sync.md), [privacy-tokens](../messages/privacy-tokens.md)
- **looks-like-but-is-not:** call keys ([srtp-rtp](../voip/srtp-rtp.md)) and [auth-creds](auth-creds.md)

## If you change this

- **Hits:** `tests/test_auth_state.cpp` (Baileys folder loads, transactions); the value codecs every reader uses (`src/auth/keys.h:171`); `Config::transactionOpts`
- **Does not hit:** [auth-creds](auth-creds.md) file

## Surfaces

| Surface | Role |
|---|---|
| apps | implement `SignalKeyStore` for a DB, or wrap in `CacheableKeyStore` |

## See

- Source: `src/auth/keys.h`, `src/auth/keys.cpp`
