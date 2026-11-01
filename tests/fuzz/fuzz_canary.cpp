// A fuzz target with a planted bug. Its committed reproducer in
// regressions/canary/ must make fuzz_replay_canary fail (WILL_FAIL in
// tests/fuzz/CMakeLists.txt): that proves the replay runner really runs every
// regression file. Not part of the libFuzzer smoke runs (tests/fuzz/targets.txt).
#include <cstddef>
#include <cstdint>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size >= 7 && std::memcmp(data, "CANARY!", 7) == 0) __builtin_trap();
  return 0;
}
