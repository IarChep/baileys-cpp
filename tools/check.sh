#!/usr/bin/env bash
# The runtime-safety check matrix (docs/superpowers/plans/2026-11-01-baileys-cpp-voip.md, Task 0).
#
#   tools/check.sh quick   before a task is done: GCC hardened Debug, Clang ASan+UBSan(+integer)
#                          with libFuzzer targets, Clang TSan; ctest in each (which also replays
#                          every fuzz corpus); 60 s of fuzzing per target this branch touches
#   tools/check.sh full    before a phase ends: quick + MSan + valgrind + 30 min per fuzz target
#                          + corpus coverage + hardened Release with the reference tests
#
# Environment:
#   BAILEYS_CHECK_DIR        build root (default: build-check)
#   BAILEYS_CHECK_CTEST_ARGS extra ctest arguments, e.g. "-E ^net$"
#   BAILEYS_CHECK_BASE       ref the branch is compared with for touched targets (default: master)
#   FUZZ_QUICK_SECONDS       per-target budget in quick (60); FUZZ_FULL_SECONDS in full (1800)
#   FUZZ_ALL=1               fuzz every target in quick, not only the touched ones
#   MSAN_LIBCXX_DIR          MSan-instrumented libc++ prefix (full MSan test set)
#   BAILEYS_CHECK_KEEP=1     keep each configuration's build tree (default: deleted once its
#                            steps are done - an instrumented build is GBs; logs are kept)
#   JOBS                     parallelism (default: nproc)
# Exit status is non-zero if any step finds anything; logs are in $BAILEYS_CHECK_DIR/logs.
set -uo pipefail

mode=${1:-quick}
[[ $mode == quick || $mode == full ]] || { echo "usage: $0 quick|full" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
out=${BAILEYS_CHECK_DIR:-$root/build-check}
logs=$out/logs
jobs=${JOBS:-$(nproc)}
base=${BAILEYS_CHECK_BASE:-master}
read -r -a ctest_extra <<<"${BAILEYS_CHECK_CTEST_ARGS:-}"
mkdir -p "$logs"

declare -a results=() targets=()
failed=0
record() {  # record <status> <step> [detail]
  results+=("$(printf '%-6s %-28s %s' "$1" "$2" "${3:-}")")
  [[ $1 == FAIL ]] && failed=1
  return 0
}

# build <name> <cc> <cxx> <cmake args...>: configure + build into $out/<name>
build() {
  local name=$1 cc=$2 cxx=$3; shift 3
  local dir=$out/$name log=$logs/$name.build.log
  echo "== $name: build"
  if CC=$cc CXX=$cxx cmake -S "$root" -B "$dir" -G Ninja -DBAILEYS_BUILD_TESTS=ON "$@" >"$log" 2>&1 &&
     cmake --build "$dir" -j "$jobs" >>"$log" 2>&1; then
    return 0
  fi
  record FAIL "$name build" "$log"
  return 1
}

# run_ctest <name> [ctest args...]
run_ctest() {
  local name=$1; shift
  local log=$logs/$name.ctest.log
  echo "== $name: ctest"
  if ctest --test-dir "$out/$name" -j "$jobs" --output-on-failure "${ctest_extra[@]}" "$@" >"$log" 2>&1; then
    record ok "$name ctest" "$(grep -Eo '[0-9]+% tests passed.*' "$log" | tail -1)"
  else
    record FAIL "$name ctest" "$log"
  fi
}

# Fuzz targets: all of them, or those whose owned paths this branch touches.
fuzz_targets() {
  local which=$1 changed=""
  if [[ $which == touched && ${FUZZ_ALL:-0} != 1 ]]; then
    local mb
    mb=$(git -C "$root" merge-base HEAD "$base" 2>/dev/null) || mb=""
    changed=$( { [[ -n $mb ]] && git -C "$root" diff --name-only "$mb"; git -C "$root" diff --name-only HEAD;
                 git -C "$root" ls-files --others --exclude-standard; } | sort -u)
  fi
  local name prefixes p
  while read -r name prefixes; do
    [[ -z $name || $name == \#* ]] && continue
    if [[ $which == all || ${FUZZ_ALL:-0} == 1 ]]; then echo "$name"; continue; fi
    for p in tests/fuzz/fuzz_$name.cpp $prefixes; do
      if grep -q "^$p" <<<"$changed"; then echo "$name"; break; fi
    done
  done <"$root/tests/fuzz/targets.txt"
}

# fuzz <build> <seconds> <targets...>: libFuzzer on a scratch copy of each corpus
fuzz() {
  local b=$1 secs=$2; shift 2
  local t
  for t in "$@"; do
    local bin=$out/$b/tests/fuzz/fuzz_$t work=$out/fuzz-work/$t log=$logs/fuzz_$t.log
    echo "== fuzz $t (${secs}s)"
    if [[ ! -x $bin ]]; then record FAIL "fuzz $t" "no binary $bin"; continue; fi
    mkdir -p "$work/corpus" "$work/artifacts"
    [[ -d $root/tests/fuzz/corpus/$t ]] && cp -rn "$root/tests/fuzz/corpus/$t/." "$work/corpus/"
    local dict=() fork=()
    [[ -f $root/tests/fuzz/dict/$t.dict ]] && dict=(-dict="$root/tests/fuzz/dict/$t.dict")
    [[ $mode == full ]] && fork=(-fork="$jobs" -ignore_crashes=0)
    if "$bin" "$work/corpus" "${dict[@]}" "${fork[@]}" -max_total_time="$secs" -timeout=25 -rss_limit_mb=4096 \
         -artifact_prefix="$work/artifacts/" -print_final_stats=1 >"$log" 2>&1; then
      record ok "fuzz $t" "$(grep -Eo 'stat::number_of_executed_units: *[0-9]+' "$log" | tail -1)"
    else
      local crash
      crash=$(ls -t "$work/artifacts"/* 2>/dev/null | head -1)
      if [[ -n $crash ]]; then
        "$bin" -minimize_crash=1 -runs=20000 -exact_artifact_path="$crash.min" "$crash" >>"$log" 2>&1
        [[ -f $crash.min ]] && crash=$crash.min
      fi
      record FAIL "fuzz $t" "reproducer: ${crash:-none} (commit it to tests/fuzz/regressions/$t/ with the fix); log $log"
    fi
  done
}

# throw_gate: every `throw` in src/ must be in tools/throw-allowlist.txt (exceptional cases;
# expected errors are wa::Result values). THROW_GATE=fail makes it fail the run.
throw_gate() {
  local found allowed new count
  found=$(cd "$root" && grep -rn -E '\bthrow\b' src --include='*.cpp' --include='*.h' |
            grep -v -E '^src/(sctp|voip/mlow)/|^src/wa_error\.h:' | grep -v -E '^[^:]+:[0-9]+:[[:space:]]*//' |
            sed -E 's/^([^:]+):[0-9]+:[[:space:]]*/\1:/' | sort -u)
  allowed=$(grep -v -E '^#|^$' "$root/tools/throw-allowlist.txt" | sed -E 's/  # .*$//' | sort -u)
  new=$(comm -23 <(printf '%s\n' "$found") <(printf '%s\n' "$allowed") | sed '/^$/d')
  count=$(printf '%s' "$new" | grep -c . || true)
  if (( count == 0 )); then
    record ok "throw gate" "no throw outside tools/throw-allowlist.txt"
  elif [[ ${THROW_GATE:-report} == fail ]]; then
    printf '%s\n' "$new" >"$logs/throw-gate.log"
    record FAIL "throw gate" "$count throws not in tools/throw-allowlist.txt: $logs/throw-gate.log"
  else
    printf '%s\n' "$new" >"$logs/throw-gate.log"
    record note "throw gate" "$count throws left to convert (report-only): $logs/throw-gate.log"
  fi
}

# done_with <name>: the configuration's steps are over; free its build tree.
done_with() {
  [[ ${BAILEYS_CHECK_KEEP:-0} == 1 ]] || rm -rf "${out:?}/$1"
}

# valgrind over every ctest command of a build (what MSan can't cover: code linking protobuf).
valgrind_tests() {
  local name=$1
  if ! command -v valgrind >/dev/null; then record skip valgrind "valgrind not installed"; return; fi
  echo "== valgrind ($name tests)"
  local vlog=$logs/valgrind.log vfail=0 tname cmd
  : >"$vlog"
  while IFS=$'\t' read -r tname cmd; do
    [[ -z $tname ]] && continue
    # shellcheck disable=SC2086
    if ! eval valgrind -q --error-exitcode=99 --leak-check=full --errors-for-leak-kinds=definite $cmd >>"$vlog" 2>&1; then
      echo "valgrind: $tname failed" >>"$vlog"; vfail=1
    fi
  done < <(ctest --test-dir "$out/$name" --show-only=json-v1 "${ctest_extra[@]}" -LE canary |
           python3 -I -c 'import json,sys,shlex
for t in json.load(sys.stdin)["tests"]:
    if t.get("command"): print(t["name"]+"\t"+" ".join(shlex.quote(c) for c in t["command"]))')
  if (( vfail )); then record FAIL valgrind "$vlog"; else record ok valgrind; fi
}

# coverage: corpus line coverage of the files each fuzz target owns.
coverage() {
  local clang_major llvmcov="" c
  clang_major=$(clang --version | grep -Eo 'version [0-9]+' | grep -Eo '[0-9]+' | head -1)
  for c in "llvm-cov-$clang_major" "$(dirname "$(readlink -f "$(command -v clang)")")/llvm-cov" llvm-cov; do
    if command -v "$c" >/dev/null && "$c" --version 2>/dev/null | grep -q "version $clang_major\."; then llvmcov=$c; break; fi
  done
  if [[ -z $llvmcov ]]; then record skip coverage "no llvm-cov for clang $clang_major"; return; fi
  if (( ${#targets[@]} == 0 )); then record skip coverage "no fuzz targets"; return; fi
  build clang-cov clang clang++ -DCMAKE_BUILD_TYPE=Debug -DBAILEYS_BUILD_EXAMPLES=OFF \
    "-DCMAKE_CXX_FLAGS=-fprofile-instr-generate -fcoverage-mapping" \
    "-DCMAKE_C_FLAGS=-fprofile-instr-generate -fcoverage-mapping" || return
  local profdata=${llvmcov/llvm-cov/llvm-profdata} t prof prefixes p f pct srcs
  for t in "${targets[@]}"; do
    prof=$out/clang-cov/$t.profraw
    LLVM_PROFILE_FILE=$prof "$out/clang-cov/tests/fuzz/fuzz_replay_$t" "$out/fuzz-work/$t/corpus" \
      "$root/tests/fuzz/corpus/$t" "$root/tests/fuzz/regressions/$t" >/dev/null 2>&1
    "$profdata" merge -o "$prof.profdata" "$prof"
    prefixes=$(awk -v n="$t" '$1==n{$1="";print}' "$root/tests/fuzz/targets.txt")
    srcs=()
    for p in $prefixes; do
      while IFS= read -r f; do srcs+=("$root/$f"); done < <(git -C "$root" ls-files "$p*" | grep -E '\.(cpp|h)$')
    done
    pct=$("$llvmcov" report "$out/clang-cov/tests/fuzz/fuzz_replay_$t" -instr-profile="$prof.profdata" "${srcs[@]}" |
          awk '/^TOTAL/{print $(NF-3)}' | tr -d %)
    if [[ -n $pct ]] && awk -v p="$pct" 'BEGIN{exit !(p>=85)}'; then
      record ok "coverage $t" "${pct}% lines"
    else
      record FAIL "coverage $t" "${pct:-?}% lines (< 85%)"
    fi
  done
  done_with clang-cov
}

if [[ $mode == quick ]]; then
  mapfile -t targets < <(fuzz_targets touched); secs=${FUZZ_QUICK_SECONDS:-60}
else
  mapfile -t targets < <(fuzz_targets all); secs=${FUZZ_FULL_SECONDS:-1800}
fi

# ------------------------------------------------------------------ quick
throw_gate
# -g1 / line tables: enough for file:line in reports, a fraction of full -g on disk.
if build gcc-debug gcc g++ -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_FLAGS_DEBUG=-g1 -DCMAKE_CXX_FLAGS_DEBUG=-g1 \
     -DBAILEYS_BUILD_EXAMPLES=ON -DBAILEYS_WERROR=ON; then
  run_ctest gcc-debug
  [[ $mode == full ]] && valgrind_tests gcc-debug
fi
done_with gcc-debug

if build clang-asan clang clang++ -DCMAKE_BUILD_TYPE=Debug -DBAILEYS_BUILD_EXAMPLES=OFF \
     -DBAILEYS_SANITIZE=address,undefined -DBAILEYS_FUZZ=ON; then
  run_ctest clang-asan
  if (( ${#targets[@]} )); then fuzz clang-asan "$secs" "${targets[@]}"; else record skip fuzz "no targets touched"; fi
fi
done_with clang-asan

if build clang-tsan clang clang++ -DCMAKE_BUILD_TYPE=Debug -DBAILEYS_BUILD_EXAMPLES=OFF -DBAILEYS_SANITIZE=thread; then
  run_ctest clang-tsan
fi
done_with clang-tsan

# ------------------------------------------------------------------ full
if [[ $mode == full ]]; then
  msan_args=(-DCMAKE_BUILD_TYPE=Debug -DBAILEYS_BUILD_EXAMPLES=OFF -DBAILEYS_SANITIZE=memory)
  [[ -n ${MSAN_LIBCXX_DIR:-} ]] && msan_args+=(-DMSAN_LIBCXX_DIR="$MSAN_LIBCXX_DIR")
  if build clang-msan clang clang++ "${msan_args[@]}"; then
    run_ctest clang-msan
    [[ -z ${MSAN_LIBCXX_DIR:-} ]] && record note clang-msan "MSAN_LIBCXX_DIR unset: canaries only, MSan-safe sets skipped"
  fi
  done_with clang-msan

  coverage

  if build gcc-release gcc g++ -DCMAKE_BUILD_TYPE=Release -DBAILEYS_BUILD_EXAMPLES=ON \
       -DBAILEYS_SCTP_REFERENCE_TESTS=ON -DBAILEYS_MLOW_RUST_REFERENCE=ON; then
    run_ctest gcc-release
  fi
  done_with gcc-release
fi

echo
echo "== tools/check.sh $mode"
printf '%s\n' "${results[@]}"
exit $failed
