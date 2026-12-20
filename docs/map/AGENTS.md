# baileys-cpp system map - catalog

Cards for the nouns and verbs of `src/` and its build, each citing source as `path:line`. How to
walk it and what the universes mean: [CONTEXT.md](CONTEXT.md). Card types: [_meta/schema.md](_meta/schema.md).

## Clusters (open the `_index.md`, then one card)

| Cluster | Holds |
|---|---|
| [core](objects/core/_index.md) | crypto, foundation types and errors, logging, WAM, protobuf |
| [binary](objects/binary/_index.md) | BinaryNode, the WABinary codec, JIDs |
| [net](objects/net/_index.md) | TCP connect and race, TLS, OS socket backends, HTTP |
| [connection](objects/connection/_index.md) | WASocket, its layers, WebSocket, Noise, Config, events |
| [auth](objects/auth/_index.md) | creds, key stores, auth folder, pre-keys, login payload |
| [signal](objects/signal/_index.md) | Signal sessions, sender keys, LID mapping, repository |
| [messages](objects/messages/_index.md) | message records, generation, send, receive, retry, media, history |
| [appstate](objects/appstate/_index.md) | app-state sync and the chats layer |
| [social](objects/social/_index.md) | groups, communities, newsletters, business, USync |
| [voip](objects/voip/_index.md) | calls: engine, media thread, relay link, SCTP, SRTP, codecs, video |
| [build](objects/build/_index.md) | CMake, check.sh, fuzzing, test suites, examples |

Flows: [processes/CONTEXT.md](processes/CONTEXT.md). Before a change: [effects/CONTEXT.md](effects/CONTEXT.md).

## Names that collide

| Word | Means here | Not to be confused with |
|---|---|---|
| makeWASocket | `socket::makeWASocket`, returns `WASocketFull` = `CallsSocket`, the top layer | `WASocket`, the bottom layer |
| SocketConfig | `auth::Config` (`src/config.h`) | `net::ConnectOptions`, `WsOptions` |
| socket | `WASocket`: one WhatsApp connection | `WsClient` (the WebSocket), `net::sock` (OS sockets), socket backends |
| `sock.ev` | `EventEmitter` on `WASocket` | `EventBuffer` (batches events), `CallsSocket` call events |
| creds.json | `auth::AuthCreds` | `AuthState` (creds + key store) |
| agent / fetchAgent | proxy URLs in `Config` | Node agents (no such object here) |
| WAProto.X | `proto::X`, nested names joined by `_` | |
| relay | `relayMessage`: sending a message | the VoIP relay link (call transport) |
| media | message media (`utils/media.h`) | call media (`voip/media.h`) |
| keys | Signal key store (`auth/keys.h`) | call keys (`voip/keys.h`) |
| Call | `voip::Call` (a live call) | `WACallEvent` (a call stanza as an event), `CallsSocket` |
