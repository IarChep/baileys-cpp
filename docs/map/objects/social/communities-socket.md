---
type: object
cluster: social
universe: live
status: verified
verified: 2026-12-20 @ 1bab8f1
entity: src/socket/communities.h
description: CommunitiesSocket - communities, linked groups, membership requests
---

# communities-socket

Port of Baileys `Socket/communities.ts` (`makeCommunitiesSocket`), built on the business socket.

## Why this shape

Communities are parent groups; the API mirrors groups' (`communityQuery`, metadata, create,
leave) plus linking and unlinking subgroups, in Baileys' order of layers.

## Shape

- `CommunitiesSocket`: `src/socket/communities.h:11`; `communityQuery`: `src/socket/communities.h:20`
- Metadata, create, create group: `src/socket/communities.h:22`, `src/socket/communities.h:27`
- Link, unlink, linked groups: `src/socket/communities.h:35`, `src/socket/communities.h:38`

## Connected to

- **owns:** nothing
- **owned-by:** [socket-layers](../connection/socket-layers.md) (above `BusinessSocket`)
- **joins:** [groups-socket](groups-socket.md) (`GroupMetadata`)
- **looks-like-but-is-not:** [groups-socket](groups-socket.md)

## If you change this

- **Hits:** community e2e cases
- **Does not hit:** messaging

## Surfaces

| Surface | Role |
|---|---|
| apps | `community*` methods |

## See

- Source: `src/socket/communities.h`
