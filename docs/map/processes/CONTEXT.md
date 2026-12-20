# processes - the flows

Each card is one movement through the code, with steps that cite the lines that run it. Open
the one you are following; its **See** names the object cards involved. Status per card:
[_index.md](_index.md) (generated).

## Runtime flows

| Flow | From -> to |
|---|---|
| [pair-device](pair-device.md) | QR or pairing code -> `pair-success` -> 515 restart |
| [connect-and-login](connect-and-login.md) | `connect()` -> WebSocket, Noise, `success` -> "open" |
| [reconnect](reconnect.md) | `end()` -> close code -> `NextAction` -> a new socket |
| [send-message](send-message.md) | `sendMessage` -> devices, sessions, per-device encryption -> relay |
| [receive-message](receive-message.md) | `<message>` -> decrypt -> ack, upsert, process -> events |
| [transfer-media](transfer-media.md) | bytes <-> encrypted CDN blob |
| [sync-app-state](sync-app-state.md) | `dirty` / `chatModify` -> patches -> sync actions |
| [sync-history](sync-history.md) | history notification -> blob -> `MessagingHistorySet` |
| [place-call](place-call.md) | offer / accept -> relay link and media thread -> terminate |

## Workflows (followed by people and agents)

| Workflow | When |
|---|---|
| [check-and-merge](check-and-merge.md) | a branch is done |
| [port-from-baileys](port-from-baileys.md) | Baileys changed something this port mirrors |

## Maintain

A new flow: copy [../_templates/process.md](../_templates/process.md) here, cite every step,
link the object cards in `consumes` / `produces`, then
`python -I docs/map/_tools/index.py docs/map/processes`.
