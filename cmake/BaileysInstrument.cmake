# Runtime-safety build modes (options in BaileysConfig.cmake). Included before third_party/, so the
# sanitizers instrument the in-tree dependencies (mbedTLS, Monocypher, yyjson, opus, IXWebSocket,
# googletest) together with our code - MSan needs every object instrumented, and ASan finds
# overflows that cross into them.
#
#   BAILEYS_SANITIZE=address,undefined   ASan + LSan + UBSan (+ float-cast-overflow), fatal
#   BAILEYS_SANITIZE=thread              TSan
#   BAILEYS_SANITIZE=memory              MSan (Clang); only MSan-safe tests are built
#   BAILEYS_SANITIZE_FLOAT_AUDIT=ON      float-divide-by-zero, reported but not fatal
#   BAILEYS_FUZZ=ON                      libFuzzer binaries; coverage feedback from OUR code only
#
# Fuzzing coverage is not global: instrumenting third_party/ too gives the fuzzer no useful
# feedback (crypto internals) and makes mbedTLS several times slower - PBKDF2 with 2^17 rounds in
# the pairing-code test went from 20 s to 70 s and past its timeout. baileys_target(<t> FUZZ_COVERAGE)
# puts it on the library parts and the fuzz targets.
#
# Debug and sanitizer builds also get a hardened standard library and pattern-initialised locals;
# other builds get the usual release hardening.
include_guard(GLOBAL)
include(CheckCXXCompilerFlag)

set(_baileys_is_clang FALSE)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  set(_baileys_is_clang TRUE)
endif()

if(BAILEYS_SANITIZE)
  # Line tables are all a sanitizer report needs (file:line in every frame) and keep instrumented
  # builds a fraction of the size of full -g.
  if(_baileys_is_clang)
    set(_san_flags -fno-omit-frame-pointer -gline-tables-only)
  else()
    set(_san_flags -fno-omit-frame-pointer -g1)
  endif()
  if(BAILEYS_SANITIZE STREQUAL "address,undefined")
    list(APPEND _san_flags -fsanitize=address,undefined,float-cast-overflow -fno-sanitize-recover=all)
    # protobuf >= 30 lays out the generated messages' globals differently when its headers see ASan
    # (PROTOBUF_MESSAGE_GLOBALS); the system libprotobuf is not built with ASan, so every message
    # call then jumps through garbage. ponytail: protobuf's own opt-out, named TEMPORARY upstream; if
    # it goes away, build protobuf from source with the same sanitizer flags.
    add_compile_definitions(PROTOBUF_MESSAGE_GLOBALS_TEMPORARY_OPTOUT)
    if(BAILEYS_SANITIZE_FLOAT_AUDIT)
      list(APPEND _san_flags -fsanitize=float-divide-by-zero -fsanitize-recover=float-divide-by-zero)
    endif()
  elseif(BAILEYS_SANITIZE STREQUAL "thread")
    list(APPEND _san_flags -fsanitize=thread)
  else()
    list(APPEND _san_flags -fsanitize=memory -fsanitize-memory-track-origins=2)
    if(MSAN_LIBCXX_DIR)
      list(APPEND _san_flags -stdlib=libc++ -nostdinc++ -isystem ${MSAN_LIBCXX_DIR}/include/c++/v1)
      add_link_options(-stdlib=libc++ -L${MSAN_LIBCXX_DIR}/lib -Wl,-rpath,${MSAN_LIBCXX_DIR}/lib)
    endif()
  endif()
  add_compile_options(${_san_flags})
  add_link_options(${_san_flags})
endif()

# Coverage feedback for libFuzzer, applied per target (baileys_target FUZZ_COVERAGE).
set(BAILEYS_FUZZ_COVERAGE_FLAGS "")
if(BAILEYS_FUZZ)
  set(BAILEYS_FUZZ_COVERAGE_FLAGS -fsanitize=fuzzer-no-link)
endif()

if(NOT MSVC)
  # Hardened standard library: bounds-checked operator[], front()/back() on empty containers, ...
  # (libstdc++ and libc++ spellings).
  add_compile_definitions($<$<OR:$<CONFIG:Debug>,$<BOOL:${BAILEYS_SANITIZE}>>:_GLIBCXX_ASSERTIONS>
    $<$<OR:$<CONFIG:Debug>,$<BOOL:${BAILEYS_SANITIZE}>>:_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_DEBUG>)
  # Uninitialised locals get a recognisable pattern instead of stale stack contents - but not
  # under MSan, which has to see them uninitialised.
  check_cxx_compiler_flag(-ftrivial-auto-var-init=pattern _baileys_has_var_init)
  if(_baileys_has_var_init AND NOT BAILEYS_SANITIZE STREQUAL "memory")
    add_compile_options($<$<OR:$<CONFIG:Debug>,$<BOOL:${BAILEYS_SANITIZE}>>:-ftrivial-auto-var-init=pattern>)
  endif()
  # Release hardening (not with sanitizers: FORTIFY's checks and ASan's interceptors overlap).
  if(NOT BAILEYS_SANITIZE)
    foreach(_f -fstack-protector-strong -fstack-clash-protection)
      string(MAKE_C_IDENTIFIER "_baileys_has${_f}" _var)
      check_cxx_compiler_flag(${_f} ${_var})
      if(${_var})
        add_compile_options($<$<NOT:$<CONFIG:Debug>>:${_f}>)  # one flag per genex: a list would split it
      endif()
    endforeach()
    add_compile_options($<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE> $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=3>)
  endif()
endif()

# The test timeout multiplier (BAILEYS_TEST_TIMEOUT_SCALE, 0 = by build): instrumented code runs
# several times slower. ctest timeouts (baileys_sanitizer_test_env) and the long waits inside tests
# (tests/test_timing.h, BAILEYS_TEST_TIMEOUT_SCALE there) both use this one number.
if(BAILEYS_TEST_TIMEOUT_SCALE GREATER 0)
  set(BAILEYS_TIMEOUT_SCALE ${BAILEYS_TEST_TIMEOUT_SCALE})
elseif(BAILEYS_SANITIZE)
  set(BAILEYS_TIMEOUT_SCALE 5)
else()
  set(BAILEYS_TIMEOUT_SCALE 1)
endif()

# Integer sanitizers for code written to be checked by them (src/sctp, src/voip, the canary): every
# unsigned wrap or narrowing there is a bug unless it goes through utils/wrapping.h. Clang only; a
# no-op elsewhere. Source properties are per directory: call it where the target is defined.
function(baileys_integer_sanitize_sources)
  if(BAILEYS_SANITIZE STREQUAL "address,undefined" AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    set_property(SOURCE ${ARGN} APPEND PROPERTY COMPILE_OPTIONS
      -fsanitize=unsigned-integer-overflow,implicit-integer-truncation,implicit-integer-sign-change)
  endif()
endfunction()

# Runtime options and scaled timeouts for every test in a directory, so a plain `ctest` in a
# sanitizer build behaves like tools/check.sh. Call at the end of a CMakeLists.txt that defines tests.
function(baileys_sanitizer_test_env)
  get_property(_tests DIRECTORY PROPERTY TESTS)
  foreach(_t IN LISTS _tests)
    get_property(_timeout TEST ${_t} PROPERTY TIMEOUT)
    if(_timeout AND BAILEYS_TIMEOUT_SCALE GREATER 1)
      math(EXPR _timeout "${_timeout} * ${BAILEYS_TIMEOUT_SCALE}")
      set_property(TEST ${_t} PROPERTY TIMEOUT ${_timeout})
    endif()
  endforeach()
  if(NOT BAILEYS_SANITIZE)
    return()
  endif()
  set(_env
    "ASAN_OPTIONS=detect_stack_use_after_return=1:strict_string_checks=1:check_initialization_order=1:strict_init_order=1:detect_leaks=1:abort_on_error=0"
    "UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1"
    "TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1:suppressions=${PROJECT_SOURCE_DIR}/tests/tsan.supp"
    "MSAN_OPTIONS=halt_on_error=1")
  foreach(_t IN LISTS _tests)
    set_property(TEST ${_t} APPEND PROPERTY ENVIRONMENT ${_env})
  endforeach()
endfunction()
