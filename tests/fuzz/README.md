# Fuzz targets

One target per file, `fuzz_<name>.cpp`, defining

```cpp
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);
extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);  // optional
```

and registered in [CMakeLists.txt](CMakeLists.txt) with
`baileys_add_fuzz_target(<name> SOURCES fuzz_<name>.cpp LIBS ...)`
([cmake/BaileysTargets.cmake](../../cmake/BaileysTargets.cmake); coverage instrumentation goes on our code only, never `third_party/`). Structured inputs use
[FuzzedDataProvider](third_party/FuzzedDataProvider.h) (vendored from LLVM).

Each target is built twice:

- `fuzz_replay_<name>`, with any compiler and always: a ctest that replays every
  file in `corpus/<name>/` and `regressions/<name>/`. Under a sanitizer build
  that is a sanitizer run over the corpus; in a GCC or MSVC build it still
  catches every crash ever found.
- `fuzz_<name>`, the libFuzzer binary, with `-DBAILEYS_FUZZ=ON
  -DBAILEYS_SANITIZE=address,undefined` and Clang.

| Directory | Contents |
|---|---|
| `corpus/<name>/` | seed inputs (valid messages, vectors from the specs); small, committed |
| `regressions/<name>/` | minimised reproducers of fixed bugs; never deleted |
| `dict/<name>.dict` | libFuzzer dictionary (tokens of the format) |
| `targets.txt` | target → owned source paths, for `tools/check.sh` |

Running one by hand:

```bash
cmake --preset fuzz                       # Clang, ASan + UBSan, BAILEYS_FUZZ=ON, in build/fuzz
cmake --build build/fuzz --target fuzz_<name>
mkdir -p /tmp/corpus && cp tests/fuzz/corpus/<name>/* /tmp/corpus/
build/fuzz/tests/fuzz/fuzz_<name> /tmp/corpus -dict=tests/fuzz/dict/<name>.dict -max_total_time=600
```

A crash: minimise it (`fuzz_<name> -minimize_crash=1 -runs=20000
-exact_artifact_path=min crash-...`), commit `min` to `regressions/<name>/`
together with the fix, so `fuzz_replay_<name>` keeps it fixed.

`fuzz_canary` has a planted bug and its reproducer in `regressions/canary/`;
its ctest passes only if the replay crashes on it, which proves the replay
runner reads regression files.
