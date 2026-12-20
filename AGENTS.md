# baileys-cpp - entry for agents

A C++23 port of Baileys (the WhatsApp Web API, TypeScript) plus 1:1 voice and video calls: one
library, `libbaileys-cpp`, with its tests and example programs.

## Where things live

| Path | What it holds |
|---|---|
| `src/` | the library; `src/baileys.h` is the public umbrella header |
| `tests/` | unit, E2E (fake WA server), interop vectors from Baileys, `voip/`, `sctp/`, `fuzz/` |
| `examples/` | programs built on the library (the only in-tree consumers) |
| `bench/` | networking, SCTP and MLow benchmarks |
| `tools/check.sh` | the sanitizer + fuzz check matrix (`quick`, `full`) |
| `docs/map/` | the system map: what each part is, and what else moves when it changes |
| `docs/superpowers/` | plans and specs of past work: the record of why things are as they are |
| `README.md` | the human manual: what it is, how it is built, writing an application, calls, building, tests, contributing |
| `third_party/` | git submodules (mbedTLS, IXWebSocket, yyjson, Monocypher, googletest, ...) |
| `Baileys/` | not tracked: a local clone of upstream Baileys, the reference being ported |

## Route by task

| If you need to | Go to |
|---|---|
| understand a part of the library | [docs/map/AGENTS.md](docs/map/AGENTS.md) |
| know what a change will hit | [docs/map/effects/CONTEXT.md](docs/map/effects/CONTEXT.md) |
| follow a flow (login, send, receive, call, ...) | [docs/map/processes/CONTEXT.md](docs/map/processes/CONTEXT.md) |
| build, run tests, add a CMake option | `cmake --workflow --preset dev`; [README.md](README.md) (Building, Tests), options in `cmake/BaileysConfig.cmake` |
| name, format or lint code | [README.md](README.md) (Contributing) |
| port a change from Baileys | [port-from-baileys](docs/map/processes/port-from-baileys.md) |
| learn why a past decision was made | `docs/superpowers/specs/`, then `docs/superpowers/plans/` |

## Rules that hold everywhere

- `README.md` and the source are the truth; the map cites them and never restates them.
- A change is done when it builds with `-Werror` and `ctest` passes; before a branch is merged,
  `tools/check.sh quick` passes ([check-and-merge](docs/map/processes/check-and-merge.md)).
- Do not edit `third_party/` (bump a submodule instead, README Building) or anything under `Baileys/`.
