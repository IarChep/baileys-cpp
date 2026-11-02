# MLow float-division audit

`BAILEYS_SANITIZE=address,undefined` with `BAILEYS_SANITIZE_FLOAT_AUDIT=ON`
(`-fsanitize=float-divide-by-zero`, recoverable), Clang, over the whole
`mlow_tests` suite except the harness-only `MlowDiff.*` and the exhaustive
`MlowMath.*` (101 tests: every fixture stream, encoder inputs from silence and
digital extremes to NaN/Inf, the 149k-input decoder corpus slice).

2026-11-02, commit after e356f52: **no reports.** A division the port makes by
zero would also be one the Rust code makes (the expressions are the same), so a
future report is fixed only if it is ours alone.
