# effects - before you change something

Find the row for what you are changing, open the cards it names (not the whole cluster), and
follow their **Hits**. The cards hold the detail; this file only routes. If a card and this
table disagree, the card is fixed and then this row.

## Inside the tree

| Changing | Open first | Then also |
|---|---|---|
| a stanza builder or handler | the layer card in [socket-layers](../objects/connection/socket-layers.md) | [binary-node](../objects/binary/binary-node.md), the flow in [../processes/CONTEXT.md](../processes/CONTEXT.md) |
| the WABinary codec or token tables | [binary-codec](../objects/binary/binary-codec.md) | [jid](../objects/binary/jid.md); `FakeWaServer` shares the codec, so trust vectors over e2e |
| JID helpers | [jid](../objects/binary/jid.md) | [lid-mapping](../objects/signal/lid-mapping.md), [signal-repository](../objects/signal/signal-repository.md) |
| TCP connect, timeouts, proxies, `ipFamily` | [net-connect](../objects/net/net-connect.md) | [ws-client](../objects/connection/ws-client.md), [http-client](../objects/net/http-client.md), [config](../objects/connection/config.md) |
| TLS or the CA bundle | [tls-stream](../objects/net/tls-stream.md) | [net-connect](../objects/net/net-connect.md) |
| an OS socket call | [socket-backends](../objects/net/socket-backends.md) | all three backends, [relay-link](../objects/voip/relay-link.md) (UDP) |
| threads, `query`, login order, `end()` | [wasocket](../objects/connection/wasocket.md) | [connect-and-login](../processes/connect-and-login.md), [reconnect](../processes/reconnect.md), [event-bus](../objects/connection/event-bus.md) |
| a `Config` field | [config](../objects/connection/config.md) | the layer that reads it; README option list |
| events or their order | [event-bus](../objects/connection/event-bus.md) | [event-buffer](../objects/connection/event-buffer.md), [examples](../objects/build/examples.md) |
| creds or key-store JSON | [auth-creds](../objects/auth/auth-creds.md), [key-store](../objects/auth/key-store.md) | Baileys interop (`check_auth_folder.mjs`), every saved auth folder |
| Signal sessions or records | [signal-session](../objects/signal/signal-session.md) | [signal-repository](../objects/signal/signal-repository.md), [send-message](../processes/send-message.md), [receive-message](../processes/receive-message.md) |
| group encryption | [sender-keys](../objects/signal/sender-keys.md) | [messages-send-socket](../objects/messages/messages-send-socket.md) |
| a message content type | [message-generation](../objects/messages/message-generation.md) | [wamessage](../objects/messages/wamessage.md), [message-processing](../objects/messages/message-processing.md) |
| send path, devices, sessions | [messages-send-socket](../objects/messages/messages-send-socket.md) | [usync](../objects/social/usync.md), [privacy-tokens](../objects/messages/privacy-tokens.md), [retry-manager](../objects/messages/retry-manager.md) |
| receive path, acks, retries | [messages-recv-socket](../objects/messages/messages-recv-socket.md) | [message-processing](../objects/messages/message-processing.md), [event-buffer](../objects/connection/event-buffer.md) |
| media encryption, upload, download | [media](../objects/messages/media.md) | [http-client](../objects/net/http-client.md), [transfer-media](../processes/transfer-media.md) |
| thumbnails, previews, waveform | [media-helpers](../objects/messages/media-helpers.md) | [cmake-options](../objects/build/cmake-options.md) (Opus, GStreamer) |
| history | [history-sync](../objects/messages/history-sync.md) | [chats-socket](../objects/appstate/chats-socket.md), [lid-mapping](../objects/signal/lid-mapping.md) |
| app state, LTHash, sync actions | [app-state-sync](../objects/appstate/app-state-sync.md) | [chats-socket](../objects/appstate/chats-socket.md), [key-store](../objects/auth/key-store.md) |
| call signaling or stanzas | [call-engine](../objects/voip/call-engine.md) | [calls-socket](../objects/voip/calls-socket.md), [fuzz-targets](../objects/build/fuzz-targets.md) |
| call media, relay, SCTP, SRTP | [media-loop](../objects/voip/media-loop.md) | [relay-link](../objects/voip/relay-link.md), [sctp-stack](../objects/voip/sctp-stack.md), [srtp-rtp](../objects/voip/srtp-rtp.md) |
| MLow, Opus, H.264 | [audio-codecs](../objects/voip/audio-codecs.md), [h264-video](../objects/voip/h264-video.md) | [fuzz-targets](../objects/build/fuzz-targets.md) |
| build options or targets | [cmake-options](../objects/build/cmake-options.md) | [check-script](../objects/build/check-script.md) |
| the check matrix | [check-script](../objects/build/check-script.md) | [check-and-merge](../processes/check-and-merge.md) |

## Pointing in from outside

The owner named no consumers outside this repository other than `examples/`; nothing outside
the tree reads its paths. What does reach in is the data format, not paths:

| Consumer | Depends on | Card |
|---|---|---|
| `examples/` (in repo, built by `check.sh`) | public API: `makeWASocket`, events, `AuthState`, call API | [examples](../objects/build/examples.md) |
| apps' saved auth folders | `creds.json` and key-store JSON in Baileys' shapes | [auth-creds](../objects/auth/auth-creds.md), [key-store](../objects/auth/key-store.md) |
| Baileys reading a C++ auth folder (and back) | the same JSON shapes, libsignal-node session records | [signal-session](../objects/signal/signal-session.md) |
| WhatsApp servers and phones | stanza shapes, token tables, offer child order | [binary-codec](../objects/binary/binary-codec.md), [call-engine](../objects/voip/call-engine.md) |
