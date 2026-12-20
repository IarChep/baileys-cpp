---
type: process
universe: live
status: verified
verified: 2026-12-20 @ 2dfc885
description: Build, ctest, check.sh quick, then merge a branch
consumes:
  - ../objects/build/cmake-options.md
  - ../objects/build/test-suites.md
  - ../objects/build/check-script.md
produces: []
---

# check-and-merge

How a change becomes mergeable here.

## Input → Movement → Output

Input: a branch with a change. Movement: per task, build the dev tree with warnings as errors and run ctest; at the end of a plan, `tools/check.sh quick` (GCC hardened, ASan+UBSan with fuzzing of touched targets, TSan); `full` before a phase ends. Output: a branch that may be merged to `master` (locally; nothing is pushed without the owner).

## Why this shape

Sanitizers and fuzzing are the gate because the code parses hostile input; running them per task would cost hours on a 13 GB machine, so per task is build+ctest and the matrix runs once per plan. `voip_media` has a timing-sensitive test that can fail under parallel load; re-run it alone before calling it a regression.

## Steps

1. Dev build and ctest, the `dev` preset (`-Werror` via `BAILEYS_WERROR`): `cmake/BaileysConfig.cmake:51`.
2. `tools/check.sh quick` with `JOBS=4` and `BAILEYS_CHECK_DIR` on a large disk: `tools/check.sh:4`, `tools/check.sh:13`.
3. Touched fuzz targets: `tests/fuzz/targets.txt:1`.
4. Logs: `$BAILEYS_CHECK_DIR/logs`; exit status non-zero on any finding: `tools/check.sh:23`.

## If you change this

- **Hits:** every merge
- **Does not hit:** library code

## Surfaces

| Surface | Role |
|---|---|
| maintainers | merge gate |

## See

- Objects: [check-script](../objects/build/check-script.md), [test-suites](../objects/build/test-suites.md), [fuzz-targets](../objects/build/fuzz-targets.md), [cmake-options](../objects/build/cmake-options.md)
- Source: `tools/check.sh`
