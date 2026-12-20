---
type: object
cluster: core
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
entity: src/common.h
description: Bytes, ScopeExit, parseInt, thread names, base64/hex, the JSON wrapper and WaError
---

# foundation

The small shared vocabulary every file uses: `wa::Bytes`, text codecs, safe integer parsing,
`ScopeExit`, `setThreadName` (`src/common.h`), the yyjson wrapper (`src/json.h`) and the
error type `WaError` (`src/wa_error.h`).

## Why this shape

`WaError` mirrors Baileys' Boom errors: a message plus an HTTP-like `statusCode` that is
either a `DisconnectReason` or the server's IQ error code, so callers branch on the code the
same way Baileys users do. `parseInt` exists because exceptions from `std::stoll` on server
text were a crash source; JSON keeps member order because Signal records rely on JS order.

## Shape

- `using Bytes = std::vector<uint8_t>`: `src/common.h:10`
- `parseInt` / `parseUint`, no exceptions, JS-like: `src/common.h:18`
- `ScopeExit`: `src/common.h:29`
- `WaError{message, statusCode, data}`: `src/wa_error.h:11`
- yyjson `Doc`, members in document order: `src/json.h:10`

## Connected to

- **owns:** none
- **owned-by:** none
- **joins:** every cluster
- **looks-like-but-is-not:** `net::NetError` / `NetTimeout` ([net-connect](../net/net-connect.md)): transport errors, not WhatsApp errors

## If you change this

- **Hits:** everything that includes `common.h`; `WaError::statusCode` values are public API (`DisconnectReason` in `src/socket/socket.h:54`), so [wasocket](../connection/wasocket.md) and [reconnect](../../processes/reconnect.md)
- **Does not hit:** [logger](logger.md)

## Surfaces

| Surface | Role |
|---|---|
| all of `src/`, examples | use |
| apps | catch `WaError` and read `statusCode` |

## See

- Source: `src/common.h`, `src/wa_error.h`, `src/json.h`
