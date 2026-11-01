# Runtime-safety build modes. Included by the top-level CMakeLists.txt before
# third_party/, so the in-tree dependencies (mbedTLS, Monocypher, yyjson, opus,
# IXWebSocket, googletest) are instrumented together with our code.
#
#   BAILEYS_SANITIZE=address,undefined   ASan + LSan + UBSan (+ float-cast-overflow), fatal
#   BAILEYS_SANITIZE=thread              TSan
#   BAILEYS_SANITIZE=memory              MSan (Clang); only MSan-safe tests are built
#   BAILEYS_SANITIZE_FLOAT_AUDIT=ON      float-divide-by-zero, reported but not fatal
#
# Debug and sanitizer builds also get a hardened standard library and
# pattern-initialised locals; other builds get the usual release hardening.

set(BAILEYS_SANITIZE "" CACHE STRING
  "Sanitizers for the whole build: empty, address,undefined, thread or memory")
set_property(CACHE BAILEYS_SANITIZE PROPERTY STRINGS "" "address,undefined" "thread" "memory")
option(BAILEYS_SANITIZE_FLOAT_AUDIT "Report float division by zero (non-fatal); needs address,undefined" OFF)
set(MSAN_LIBCXX_DIR "" CACHE PATH "Prefix of an MSan-instrumented libc++ (enables the full MSan test set)")

include(CheckCXXCompilerFlag)
set(_baileys_is_clang FALSE)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  set(_baileys_is_clang TRUE)
endif()

if(BAILEYS_SANITIZE)
  if(MSVC)
    message(FATAL_ERROR "BAILEYS_SANITIZE: GCC or Clang only")
  endif()
  if(NOT BAILEYS_SANITIZE MATCHES "^(address,undefined|thread|memory)$")
    message(FATAL_ERROR "BAILEYS_SANITIZE: '${BAILEYS_SANITIZE}' is not one of address,undefined | thread | memory")
  endif()
  # Line tables are all a sanitizer report needs (file:line in every frame) and
  # keep instrumented builds a fraction of the size of full -g.
  if(_baileys_is_clang)
    set(_san_flags -fno-omit-frame-pointer -gline-tables-only)
  else()
    set(_san_flags -fno-omit-frame-pointer -g1)
  endif()
  if(BAILEYS_SANITIZE STREQUAL "address,undefined")
    list(APPEND _san_flags -fsanitize=address,undefined,float-cast-overflow -fno-sanitize-recover=all)
    # protobuf >= 30 lays out the generated messages' globals differently when
    # its headers see ASan (PROTOBUF_MESSAGE_GLOBALS); the system libprotobuf is
    # not built with ASan, so every message call then jumps through garbage.
    # ponytail: protobuf's own opt-out, named TEMPORARY upstream; if it goes
    # away, build protobuf from source with the same sanitizer flags.
    add_compile_definitions(PROTOBUF_MESSAGE_GLOBALS_TEMPORARY_OPTOUT)
    if(BAILEYS_SANITIZE_FLOAT_AUDIT)
      list(APPEND _san_flags -fsanitize=float-divide-by-zero -fsanitize-recover=float-divide-by-zero)
    endif()
  elseif(BAILEYS_SANITIZE STREQUAL "thread")
    list(APPEND _san_flags -fsanitize=thread)
  else()
    if(NOT _baileys_is_clang)
      message(FATAL_ERROR "BAILEYS_SANITIZE=memory needs Clang")
    endif()
    list(APPEND _san_flags -fsanitize=memory -fsanitize-memory-track-origins=2)
    if(MSAN_LIBCXX_DIR)
      list(APPEND _san_flags -stdlib=libc++ -nostdinc++ -isystem ${MSAN_LIBCXX_DIR}/include/c++/v1)
      add_link_options(-stdlib=libc++ -L${MSAN_LIBCXX_DIR}/lib -Wl,-rpath,${MSAN_LIBCXX_DIR}/lib)
    endif()
  endif()
  add_compile_options(${_san_flags})
  add_link_options(${_san_flags})
  message(STATUS "baileys-cpp sanitizers: ${BAILEYS_SANITIZE}")
elseif(BAILEYS_SANITIZE_FLOAT_AUDIT)
  message(FATAL_ERROR "BAILEYS_SANITIZE_FLOAT_AUDIT needs BAILEYS_SANITIZE=address,undefined")
endif()

if(NOT MSVC)
  # Hardened standard library: bounds-checked operator[], front()/back() on
  # empty containers, ... (libstdc++ and libc++ spellings).
  add_compile_definitions($<$<OR:$<CONFIG:Debug>,$<BOOL:${BAILEYS_SANITIZE}>>:_GLIBCXX_ASSERTIONS>
    $<$<OR:$<CONFIG:Debug>,$<BOOL:${BAILEYS_SANITIZE}>>:_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_DEBUG>)
  # Uninitialised locals get a recognisable pattern instead of stale stack
  # contents - but not under MSan, which has to see them uninitialised.
  check_cxx_compiler_flag(-ftrivial-auto-var-init=pattern _baileys_has_var_init)
  if(_baileys_has_var_init AND NOT BAILEYS_SANITIZE STREQUAL "memory")
    add_compile_options($<$<OR:$<CONFIG:Debug>,$<BOOL:${BAILEYS_SANITIZE}>>:-ftrivial-auto-var-init=pattern>)
  endif()
  # Release hardening (not with sanitizers: FORTIFY's checks and ASan's
  # interceptors overlap).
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

# Integer sanitizers for code written to be checked by them (src/sctp,
# src/voip, the canary): every unsigned wrap or narrowing there is a bug
# unless it goes through utils/wrapping.h. Clang only; a no-op elsewhere.
# Source properties are per directory: call it where the target is defined.
function(baileys_integer_sanitize_sources)
  if(BAILEYS_SANITIZE STREQUAL "address,undefined" AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    set_property(SOURCE ${ARGN} APPEND PROPERTY COMPILE_OPTIONS
      -fsanitize=unsigned-integer-overflow,implicit-integer-truncation,implicit-integer-sign-change)
  endif()
endfunction()

# Runtime options for every test in a directory, so a plain `ctest` in a
# sanitizer build behaves like tools/check.sh. Call at the end of a
# CMakeLists.txt that defines tests.
function(baileys_sanitizer_test_env)
  if(NOT BAILEYS_SANITIZE)
    return()
  endif()
  set(_env
    "ASAN_OPTIONS=detect_stack_use_after_return=1:strict_string_checks=1:check_initialization_order=1:strict_init_order=1:detect_leaks=1:abort_on_error=0"
    "UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1"
    "TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1:suppressions=${PROJECT_SOURCE_DIR}/tests/tsan.supp"
    "MSAN_OPTIONS=halt_on_error=1")
  get_property(_tests DIRECTORY PROPERTY TESTS)
  foreach(_t IN LISTS _tests)
    set_property(TEST ${_t} APPEND PROPERTY ENVIRONMENT ${_env})
    # Instrumented code runs several times slower (pairing code: PBKDF2 with
    # 2^17 iterations through instrumented mbedTLS); explicit timeouts scale.
    get_property(_timeout TEST ${_t} PROPERTY TIMEOUT)
    if(_timeout)
      math(EXPR _timeout "${_timeout} * 5")
      set_property(TEST ${_t} PROPERTY TIMEOUT ${_timeout})
    endif()
  endforeach()
endfunction()
