---
type: process
universe: live
status: verified
verified: 2026-12-20 @ bc5a480
description: Bring a Baileys change into the C++ port with its vectors
consumes:
  - ../objects/build/test-suites.md
produces: []
---

# port-from-baileys

How a change in Baileys (TypeScript) is carried into this port.

## Input → Movement → Output

Input: a Baileys commit (reference checkout in the git-ignored `Baileys/` folder, never edited). Movement: find the C++ file that ports the TS file (each says "Port of Baileys/src/..."), port the change in the same shape, regenerate vectors from the JS side when wire or storage formats change. Output: a C++ change whose tests compare against Baileys' own output.

## Why this shape

Interoperability (auth folders, stored records, stanzas) is the product, so the TS file is the spec and vectors come from running it, not from reading it. Names stay Baileys' (even misspellings, as aliases) so later ports stay mechanical.

## Steps

1. Reference checkout: `Baileys/` (git-ignored, `.gitignore:1`).
2. Find the port: `grep -rn "Port of Baileys/src/<path>" src/`; e.g. `src/binary/binary.h:7`, `src/utils/messages.h:17`.
3. Vectors: `tests/interop/gen_vectors.mjs`, `gen_messages.mjs`, `gen_appstate.mjs`, `check_auth_folder.mjs`.
4. Then [check-and-merge](check-and-merge.md).

## If you change this

- **Hits:** the cards of the ported files (update their `verified`)
- **Does not hit:** VoIP (ported from meowcaller and whatsapp-rust, not Baileys)

## Surfaces

| Surface | Role |
|---|---|
| maintainers | keeping up with Baileys |

## See

- Objects: [test-suites](../objects/build/test-suites.md), [message-generation](../objects/messages/message-generation.md), [binary-codec](../objects/binary/binary-codec.md)
- Source: `tests/interop/`
