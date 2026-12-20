---
type: object
cluster: build
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: CMakeLists.txt
description: CMake targets, BAILEYS_* options, presets and toolchains - library, proto, sctp, mlow, backends, sanitizers, fuzz
---

# cmake-options

The build: `baileys-cpp` plus object/static parts (`wa_proto`, `baileys_sctp`,
`baileys_mlow`), all switches named `BAILEYS_*`, dependencies vendored in `third_party/`.

## Why this shape

The library must build for desktop, Android, Windows (incl. WP8.1) and Symbian from one tree
with no system dependencies beyond a compiler, so everything is vendored and optional pieces
(Opus, GStreamer, libsodium) are switches. Tests, examples and install rules are on only when
this is the top-level project.

## Shape

- Entry: `CMakeLists.txt:6` includes `cmake/BaileysProject.cmake`, which pulls in Config, Tags, Instrument, Targets: `cmake/BaileysProject.cmake:13` .. `cmake/BaileysProject.cmake:16`
- Options: `cmake/BaileysConfig.cmake:15` onwards (every `BAILEYS_*` of the library); checks of how they combine, free space, no in-source builds: `cmake/BaileysConfig.cmake:71` onwards
- Socket backend: `cmake/BaileysConfig.cmake:29`
- One summary line per configure: `baileys_summary()` in `cmake/BaileysTags.cmake`
- Presets (`dev`, `clang`, `asan`, `fuzz`, `tsan`, `msan`, `coverage`, `release`, `release-reference`, `aarch64`, `mingw`), each in `build/<preset>`: `CMakePresets.json`
- Cross toolchains, the target's libraries from `BAILEYS_SYSROOT` only: `cmake/toolchains/aarch64-linux-gnu.cmake`, `cmake/toolchains/mingw-w64.cmake`
- `wa_proto`: `CMakeLists.txt:41`; `baileys_sctp`: `CMakeLists.txt:55`; MLow: `CMakeLists.txt:61`
- `baileys-cpp`: `CMakeLists.txt:104`; MinGW `WIN32` macro fix: `CMakeLists.txt:138`
- Sanitizers, hardening, test timeout scale: `cmake/BaileysInstrument.cmake`; fuzz coverage flags: `cmake/BaileysInstrument.cmake:61`; scale: `cmake/BaileysInstrument.cmake:92`
- Target helpers `baileys_target`, `baileys_test`, `baileys_add_fuzz_target`: `cmake/BaileysTargets.cmake:42`, `cmake/BaileysTargets.cmake:50`, `cmake/BaileysTargets.cmake:83`

## Connected to

- **owns:** every target
- **owned-by:** none
- **joins:** [check-script](check-script.md), [fuzz-targets](fuzz-targets.md), [test-suites](test-suites.md), [examples](examples.md), [socket-backends](../net/socket-backends.md), [proto](../core/proto.md)
- **looks-like-but-is-not:** `build/` directories in the working tree (local build output: presets build in `build/<preset>`, `tools/check.sh` in `build/check`; `build/` may be a symlink to a larger disk)

## If you change this

- **Hits:** every configuration `tools/check.sh` builds; consumers using `add_subdirectory` or the installed package; README "Building"
- **Does not hit:** runtime behaviour, except through options

## Surfaces

| Surface | Role |
|---|---|
| apps | `add_subdirectory` / `find_package`, `BAILEYS_*` options |

## See

- Source: `CMakeLists.txt`, `cmake/`
