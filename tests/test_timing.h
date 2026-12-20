#pragma once
// Long waits inside tests, scaled like the ctest timeouts: instrumented builds (sanitizers) run
// several times slower, and a wait sized for a plain build then fails a test that is only slow.
// BAILEYS_TEST_TIMEOUT_SCALE comes from the build (cmake/BaileysInstrument.cmake, baileys_test()).
// Only for waits on work this process does (crypto, a whole login); protocol timeouts under test
// keep their real values.
#include <chrono>

#ifndef BAILEYS_TEST_TIMEOUT_SCALE
#define BAILEYS_TEST_TIMEOUT_SCALE 1
#endif

namespace wa::test {

inline constexpr int kTimeoutScale = BAILEYS_TEST_TIMEOUT_SCALE;

template <class Rep, class Period>
constexpr std::chrono::duration<Rep, Period> scaled(std::chrono::duration<Rep, Period> d) {
  return d * kTimeoutScale;
}

}  // namespace wa::test
