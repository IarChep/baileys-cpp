# Options of baileys-cpp, their defaults per platform, and the checks of how they combine. The
# library's BAILEYS_* cache variables are all declared here, so this file is the list of what can be
# set (switches of one test suite stay next to it: BAILEYS_MLOW_* in tests/voip/mlow and
# src/voip/mlow); a wrong combination stops the configure with the reason instead of failing later.
include_guard(GLOBAL)

# Tests, examples and install rules default ON only when this is the top-level project.
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(_baileys_top ON)
else()
  set(_baileys_top OFF)
endif()

# --- what to build ---
option(BAILEYS_BUILD_TESTS "Build the unit/integration tests" ${_baileys_top})
option(BAILEYS_BUILD_EXAMPLES "Build the example programs (examples/)" ${_baileys_top})
option(BAILEYS_BUILD_BENCH "Build the networking benchmarks against IXWebSocket (bench/)" OFF)
option(BAILEYS_INSTALL "Generate install rules for the library and its headers" ${_baileys_top})
option(BAILEYS_SHARED "Build libbaileys-cpp as a shared library" OFF)
option(BAILEYS_SCTP_REFERENCE_TESTS "Test and benchmark src/sctp against usrsctp (fetches it)" OFF)

# --- optional parts ---
option(BAILEYS_WITH_OPUS "Decode Ogg/Opus voice notes for their waveform (third_party/opus)" ON)
option(BAILEYS_WITH_GSTREAMER "Video thumbnails through GStreamer (utils::makeGStreamerVideoThumbnailer)" OFF)
option(BAILEYS_WITH_SODIUM "Curve25519 math (X25519, XEdDSA) through the system libsodium instead of Monocypher" OFF)

# --- the socket backend (src/net/sockets.h): posix, win32, symbian, or the path of your own
#     implementation of that header (relative to the top-level source dir); empty: by platform ---
set(BAILEYS_NET_BACKEND "" CACHE STRING
  "Socket backend: posix, win32, symbian or a path to a .cpp implementing net/sockets.h")
if(BAILEYS_NET_BACKEND STREQUAL "")
  if(WIN32)
    set(BAILEYS_NET_BACKEND win32)
  elseif(SYMBIAN_TARGET_ARCH OR CMAKE_SYSTEM_NAME STREQUAL "Symbian")  # symbian-platform's toolchain sets the former
    set(BAILEYS_NET_BACKEND symbian)
  else()
    set(BAILEYS_NET_BACKEND posix)
  endif()
endif()
if(BAILEYS_NET_BACKEND MATCHES "^(posix|win32|symbian)$")
  set(BAILEYS_NET_BACKEND_SOURCE ${PROJECT_SOURCE_DIR}/src/net/sockets_${BAILEYS_NET_BACKEND}.cpp)
else()
  get_filename_component(BAILEYS_NET_BACKEND_SOURCE "${BAILEYS_NET_BACKEND}" ABSOLUTE BASE_DIR "${CMAKE_SOURCE_DIR}")
  if(NOT EXISTS "${BAILEYS_NET_BACKEND_SOURCE}")
    message(FATAL_ERROR "baileys-cpp: BAILEYS_NET_BACKEND: no such file: ${BAILEYS_NET_BACKEND}")
  endif()
endif()

# --- warnings (our targets only, never third_party/) ---
option(BAILEYS_WARNINGS "Compiler warnings for the library, tests and examples" ${_baileys_top})
option(BAILEYS_WERROR "Treat those warnings as errors (CI)" OFF)

# --- instrumentation (cmake/BaileysInstrument.cmake, tools/check.sh) ---
set(BAILEYS_SANITIZE "" CACHE STRING
  "Sanitizers for the whole build: empty, address,undefined, thread or memory")
set_property(CACHE BAILEYS_SANITIZE PROPERTY STRINGS "" "address,undefined" "thread" "memory")
option(BAILEYS_SANITIZE_FLOAT_AUDIT "Report float division by zero (non-fatal); needs address,undefined" OFF)
set(MSAN_LIBCXX_DIR "" CACHE PATH "Prefix of an MSan-instrumented libc++ (enables the full MSan test set)")
option(BAILEYS_FUZZ "Build libFuzzer binaries for tests/fuzz (Clang, with BAILEYS_SANITIZE=address,undefined)" OFF)
# How much longer tests may take than in a plain build: ctest timeouts and the long waits inside
# tests (tests/test_timing.h) are multiplied by it. 0: by build (1 plain, 5 with sanitizers).
set(BAILEYS_TEST_TIMEOUT_SCALE 0 CACHE STRING "Multiplier of test timeouts (0: 1, or 5 with sanitizers)")

# --- where the build goes ---
# A sanitizer build tree is a few GB and a full debug one about 3 GB; a disk that fills up halfway
# fails in ar or the linker with an unrelated-looking error. Below this many GB free in the build
# directory the configure stops (0 turns the check off).
set(BAILEYS_MIN_FREE_GB 3 CACHE STRING "Free space the build directory needs, in GB (0: no check)")

# ---------------------------------------------------------------- checks
if(CMAKE_BINARY_DIR STREQUAL CMAKE_SOURCE_DIR)
  message(FATAL_ERROR "baileys-cpp: in-source build. Use a preset (`cmake --preset dev`, builds in build/dev) "
                      "or `cmake -S . -B build/<name>`, then remove CMakeCache.txt and CMakeFiles/ from the source tree.")
endif()
if(BAILEYS_MIN_FREE_GB AND CMAKE_HOST_UNIX AND _baileys_top)
  execute_process(COMMAND df -Pk "${CMAKE_BINARY_DIR}" OUTPUT_VARIABLE _df RESULT_VARIABLE _df_rc ERROR_QUIET)
  if(_df_rc EQUAL 0 AND _df MATCHES "\n[^ ]+ +[0-9]+ +[0-9]+ +([0-9]+)")
    math(EXPR BAILEYS_FREE_GB "${CMAKE_MATCH_1} / 1048576")
    if(BAILEYS_FREE_GB LESS BAILEYS_MIN_FREE_GB)
      message(FATAL_ERROR "baileys-cpp: ${CMAKE_BINARY_DIR} has ${BAILEYS_FREE_GB} GB free, the build needs about "
                          "${BAILEYS_MIN_FREE_GB} GB. Build on a larger disk (presets build in build/<preset>: make "
                          "build/ a symlink to it), or -DBAILEYS_MIN_FREE_GB=0 to build anyway.")
    endif()
  endif()
endif()

if(BAILEYS_SANITIZE AND NOT BAILEYS_SANITIZE MATCHES "^(address,undefined|thread|memory)$")
  message(FATAL_ERROR "baileys-cpp: BAILEYS_SANITIZE='${BAILEYS_SANITIZE}' is not one of address,undefined | thread | memory")
endif()
if(BAILEYS_SANITIZE AND MSVC)
  message(FATAL_ERROR "baileys-cpp: BAILEYS_SANITIZE: GCC or Clang only")
endif()
if(BAILEYS_SANITIZE STREQUAL "memory" AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "baileys-cpp: BAILEYS_SANITIZE=memory needs Clang (the msan preset)")
endif()
if(BAILEYS_SANITIZE_FLOAT_AUDIT AND NOT BAILEYS_SANITIZE STREQUAL "address,undefined")
  message(FATAL_ERROR "baileys-cpp: BAILEYS_SANITIZE_FLOAT_AUDIT needs BAILEYS_SANITIZE=address,undefined")
endif()
if(MSAN_LIBCXX_DIR AND NOT BAILEYS_SANITIZE STREQUAL "memory")
  message(FATAL_ERROR "baileys-cpp: MSAN_LIBCXX_DIR is for BAILEYS_SANITIZE=memory")
endif()
if(BAILEYS_FUZZ AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "baileys-cpp: BAILEYS_FUZZ needs Clang (libFuzzer); the fuzz preset sets it up")
endif()
if(BAILEYS_FUZZ AND NOT BAILEYS_SANITIZE STREQUAL "address,undefined")
  message(FATAL_ERROR "baileys-cpp: BAILEYS_FUZZ needs BAILEYS_SANITIZE=address,undefined")
endif()
if(BAILEYS_BUILD_BENCH AND NOT BAILEYS_BUILD_TESTS)
  message(FATAL_ERROR "baileys-cpp: BAILEYS_BUILD_BENCH needs BAILEYS_BUILD_TESTS (IXWebSocket)")
endif()
if(NOT BAILEYS_TEST_TIMEOUT_SCALE MATCHES "^[0-9]+$")
  message(FATAL_ERROR "baileys-cpp: BAILEYS_TEST_TIMEOUT_SCALE='${BAILEYS_TEST_TIMEOUT_SCALE}' is not a whole number")
endif()
if(CMAKE_CROSSCOMPILING AND BAILEYS_BUILD_TESTS AND NOT CMAKE_CROSSCOMPILING_EMULATOR)
  message(STATUS "baileys-cpp: cross build without CMAKE_CROSSCOMPILING_EMULATOR: tests are built, not run")
endif()
