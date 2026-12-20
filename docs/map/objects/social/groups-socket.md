---
type: object
cluster: social
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
entity: src/socket/groups.h
description: GroupsSocket - group metadata, create/leave, participants, invites, settings
---

# groups-socket

Port of Baileys `Socket/groups.ts` (`makeGroupsSocket`): group queries on `w:g2`.

## Why this shape

Thin stanza wrappers: each method builds Baileys' exact `<iq xmlns="w:g2">` and parses the
answer into `GroupMetadata`; `groupMetadata` results can be cached through
`Config::cachedGroupMetadata` because sending to a group needs its participants.

## Shape

- `GroupsSocket`: `src/socket/groups.h:12`; `groupQuery`: `src/socket/groups.h:21`
- Metadata: `src/socket/groups.h:23`, `src/socket/groups.h:25`; parser `src/utils/group_metadata.h:12`; type `src/types/contact.h:41`
- Create, leave, subject, description: `src/socket/groups.h:27`
- Participants and join requests: `src/socket/groups.h:34`, `src/socket/groups.h:38`
- Invites: `src/socket/groups.h:44`

## Connected to

- **owns:** nothing
- **owned-by:** [socket-layers](../connection/socket-layers.md) (above `ChatsSocket`)
- **joins:** [communities-socket](communities-socket.md) (same stanzas, other namespace), [messages-send-socket](../messages/messages-send-socket.md) (participants for fan-out), [binary-node](../binary/binary-node.md)
- **looks-like-but-is-not:** [newsletter-socket](newsletter-socket.md) (channels, GraphQL)

## If you change this

- **Hits:** group e2e; `examples/group_manager.cpp`
- **Does not hit:** [sender-keys](../signal/sender-keys.md)

## Surfaces

| Surface | Role |
|---|---|
| apps | `group*` methods |

## See

- Source: `src/socket/groups.h`, `src/socket/groups.cpp`
