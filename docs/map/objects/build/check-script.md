---
type: object
cluster: build
universe: live
status: verified
verified: 2026-12-20 @ ce5faeb
entity: tools/check.sh
description: tools/check.sh quick|full - GCC hardened, Clang ASan+UBSan with fuzzing, TSan, (MSan, valgrind)
---

# check-script

`tools/check.sh`: the runtime-safety matrix run before work is called done. `quick`: GCC
hardened Debug, Clang ASan+UBSan with libFuzzer targets, Clang TSan, ctest in each, 60 s of
fuzzing per touched target. `full`: also MSan, valgrind, 30 min per target, coverage.

## Why this shape

The library parses hostile network input in C++, so sanitizers and fuzzing are the gate, not
an extra. Only targets whose sources a branch touched are fuzzed in `quick`
(`tests/fuzz/targets.txt`), which keeps it tractable; build trees are deleted after each
configuration because an instrumented build is gigabytes.

## Shape

- Modes and environment (`BAILEYS_CHECK_DIR`, `JOBS`, `FUZZ_ALL`, ...): `tools/check.sh:4`, `tools/check.sh:13`
- Mode check: `tools/check.sh:27`
- Helpers `build`, `run_ctest`, `fuzz_targets`, `fuzz`: `tools/check.sh:45`, `tools/check.sh:58`, `tools/check.sh:70`, `tools/check.sh:89`
- The matrix, one preset each: GCC `dev` `tools/check.sh:181`, ASan `fuzz` `tools/check.sh:187`, TSan `tsan` `tools/check.sh:193`; `build()` configures a preset into the check dir: `tools/check.sh:45`

## Connected to

- **owns:** `$BAILEYS_CHECK_DIR/logs`
- **owned-by:** none
- **joins:** [cmake-options](cmake-options.md), [fuzz-targets](fuzz-targets.md), [test-suites](test-suites.md), [check-and-merge](../../processes/check-and-merge.md)
- **looks-like-but-is-not:** a plain `ctest` run in a dev build (what each task uses)

## If you change this

- **Hits:** the merge gate; machine load (13 GB box: use `JOBS=4`, `BAILEYS_CHECK_DIR` on a big disk; default `build/check`)
- **Does not hit:** the library

## Surfaces

| Surface | Role |
|---|---|
| maintainers | before merging |

## See

- Source: `tools/check.sh`
