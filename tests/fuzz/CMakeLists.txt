# Fuzz targets: one tests/fuzz/fuzz_<name>.cpp each (LLVMFuzzerTestOneInput).
# Always built as fuzz_replay_<name> (any compiler) and run by ctest over
# corpus/<name>/ and regressions/<name>/; with BAILEYS_FUZZ=ON (Clang) also as
# the libFuzzer binary fuzz_<name>. See README.md here.

# The planted-bug canary proves the replay runner runs regression files: its
# ctest passes only when the replay crashes on regressions/canary/crash-planted.
baileys_add_fuzz_target(canary SOURCES fuzz_canary.cpp EXPECT_CRASH crash-planted)

baileys_sanitizer_test_env()
