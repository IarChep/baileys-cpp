---
type: object
cluster: connection
universe: live
status: verified
verified: 2026-12-20 @ 1bab8f1
entity: src/socket/make_socket.h
description: makeWASocket and the inheritance chain WASocket -> Chats -> ... -> Communities -> Calls
---

# socket-layers

`makeWASocket` returns `WASocketFull`, which is `CallsSocket`: the top of a single
inheritance chain where each layer ports one Baileys `Socket/*.ts` file.

## Why this shape

Baileys builds the socket by function composition (`makeChatsSocket(makeSocket(...))`), each
layer spreading the previous one's methods. Single inheritance in the same order keeps every
ported method in the file that mirrors its TS source and lets later layers call earlier ones.

## Shape

- `WASocketFull = CallsSocket`, `makeWASocket`: `src/socket/make_socket.h:9`, `src/socket/make_socket.h:11`
- The chain, bottom to top: `WASocket` -> `ChatsSocket` `src/socket/chats.h:21` -> `GroupsSocket` `src/socket/groups.h:13` -> `NewsletterSocket` `src/socket/newsletter.h:13` -> `MessagesSendSocket` `src/socket/messages_send.h:50` -> `MessagesRecvSocket` `src/socket/messages_recv.h:17` -> `BusinessSocket` `src/socket/business.h:13` -> `CommunitiesSocket` `src/socket/communities.h:12` -> `CallsSocket` `src/socket/calls.h:28`
- README's layer list stops at `CommunitiesSocket`; the code adds `CallsSocket` on top (the code wins)

## Connected to

- **owns:** nothing beyond the layers
- **owned-by:** apps
- **joins:** each layer card: [wasocket](wasocket.md), [chats-socket](../appstate/chats-socket.md), [groups-socket](../social/groups-socket.md), [newsletter-socket](../social/newsletter-socket.md), [messages-send-socket](../messages/messages-send-socket.md), [messages-recv-socket](../messages/messages-recv-socket.md), [business-socket](../social/business-socket.md), [communities-socket](../social/communities-socket.md), [calls-socket](../voip/calls-socket.md)
- **looks-like-but-is-not:** `WASocket` alone: tests construct the bottom layer directly (`tests/test_e2e.cpp`), apps get the whole chain

## If you change this

- **Hits:** the order decides which layer's methods another can call; inserting a layer changes every constructor above it; `examples/common/`
- **Does not hit:** any single layer's stanza handling

## Surfaces

| Surface | Role |
|---|---|
| apps, examples | `makeWASocket(cfg, auth)` |

## See

- Source: `src/socket/make_socket.h`
