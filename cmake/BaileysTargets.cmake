# Declarative helpers: our targets and tests are made through these, so warnings, instrumentation
# and test settings come from one place.
#
#   baileys_target(<t> [FUZZ_COVERAGE])        warnings (BAILEYS_WARNINGS) on one of our targets;
#                                              FUZZ_COVERAGE: libFuzzer coverage when BAILEYS_FUZZ
#                                              (library parts and fuzz targets, never third_party/)
#
#   baileys_test(<name>                        executable test_<name> from test_<name>.cpp, ctest <name>
#                [EXECUTABLE exe] [SOURCES ...] [LIBS ...] [STANDALONE]
#                [DEFINES ...] [INCLUDES ...] [TIMEOUT seconds]
#                [INTEROP] [VECTORS] [INTEGER_SANITIZE])
#        links baileys-cpp (not with STANDALONE) and GTest::gtest_main; INTEROP / VECTORS define
#        WA_INTEROP_DIR / WA_VOIP_VECTORS_DIR; INTEGER_SANITIZE puts the integer sanitizers on its
#        sources; TIMEOUT is for a plain build and is scaled (BAILEYS_TIMEOUT_SCALE) by
#        baileys_sanitizer_test_env() at the end of the directory.
#
#   baileys_add_fuzz_target(<name> SOURCES ... [LIBS ...] [EXPECT_CRASH <file>])
#        fuzz_replay_<name> (any compiler, in ctest: replays tests/fuzz/corpus/<name>/ and
#        regressions/<name>/) and, with BAILEYS_FUZZ, the libFuzzer binary fuzz_<name>.
include_guard(GLOBAL)

# Warnings for our own targets (never third_party/).
function(baileys_set_warnings target)
  if(NOT BAILEYS_WARNINGS)
    return()
  endif()
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /permissive-)
    if(BAILEYS_WERROR)
      target_compile_options(${target} PRIVATE /WX)
    endif()
  else()
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wnon-virtual-dtor
      -Wold-style-cast -Woverloaded-virtual -Wimplicit-fallthrough
      -Wno-missing-field-initializers)  # designated initializers leave the rest defaulted on purpose
    if(BAILEYS_WERROR)
      target_compile_options(${target} PRIVATE -Werror)
    endif()
  endif()
endfunction()

function(baileys_target target)
  cmake_parse_arguments(A "FUZZ_COVERAGE" "" "" ${ARGN})
  baileys_set_warnings(${target})
  if(A_FUZZ_COVERAGE AND BAILEYS_FUZZ_COVERAGE_FLAGS)
    target_compile_options(${target} PRIVATE ${BAILEYS_FUZZ_COVERAGE_FLAGS})
  endif()
endfunction()

function(baileys_test name)
  cmake_parse_arguments(A "STANDALONE;INTEROP;VECTORS;INTEGER_SANITIZE" "EXECUTABLE;TIMEOUT"
                        "SOURCES;LIBS;DEFINES;INCLUDES" ${ARGN})
  if(NOT A_EXECUTABLE)
    set(A_EXECUTABLE test_${name})
  endif()
  if(NOT A_SOURCES)
    set(A_SOURCES ${A_EXECUTABLE}.cpp)
  endif()
  add_executable(${A_EXECUTABLE} ${A_SOURCES})
  if(NOT A_STANDALONE)
    target_link_libraries(${A_EXECUTABLE} PRIVATE baileys-cpp)
  endif()
  target_link_libraries(${A_EXECUTABLE} PRIVATE ${A_LIBS} GTest::gtest_main)
  if(A_INTEROP)
    list(APPEND A_DEFINES WA_INTEROP_DIR="${PROJECT_SOURCE_DIR}/tests/interop")
  endif()
  if(A_VECTORS)
    list(APPEND A_DEFINES WA_VOIP_VECTORS_DIR="${PROJECT_SOURCE_DIR}/tests/voip/vectors")
  endif()
  target_compile_definitions(${A_EXECUTABLE} PRIVATE ${A_DEFINES}
    BAILEYS_TEST_TIMEOUT_SCALE=${BAILEYS_TIMEOUT_SCALE})  # tests/test_timing.h
  target_include_directories(${A_EXECUTABLE} PRIVATE ${PROJECT_SOURCE_DIR}/tests ${A_INCLUDES})
  if(A_INTEGER_SANITIZE)
    baileys_integer_sanitize_sources(${A_SOURCES})
  endif()
  baileys_target(${A_EXECUTABLE})
  add_test(NAME ${name} COMMAND ${A_EXECUTABLE})
  if(A_TIMEOUT)
    set_tests_properties(${name} PROPERTIES TIMEOUT ${A_TIMEOUT})
  endif()
endfunction()

function(baileys_add_fuzz_target name)
  cmake_parse_arguments(F "" "EXPECT_CRASH" "SOURCES;LIBS" ${ARGN})
  set(_dir ${PROJECT_SOURCE_DIR}/tests/fuzz)
  add_executable(fuzz_replay_${name} ${F_SOURCES} ${_dir}/replay_main.cpp)
  target_include_directories(fuzz_replay_${name} SYSTEM PRIVATE ${_dir}/third_party)
  target_link_libraries(fuzz_replay_${name} PRIVATE ${F_LIBS})
  if(F_EXPECT_CRASH)
    # ctest's WILL_FAIL does not cover deaths by signal, which is how fuzz bugs end.
    add_test(NAME fuzz_replay_${name}
      COMMAND ${CMAKE_COMMAND} -DCMD=$<TARGET_FILE:fuzz_replay_${name}> -DARGS=${_dir}/regressions/${name}
        -DEXPECT=${F_EXPECT_CRASH} -P ${_dir}/expect_crash.cmake)
    set_tests_properties(fuzz_replay_${name} PROPERTIES LABELS "fuzz;canary")
  else()
    add_test(NAME fuzz_replay_${name} COMMAND fuzz_replay_${name} ${_dir}/corpus/${name} ${_dir}/regressions/${name})
    set_tests_properties(fuzz_replay_${name} PROPERTIES LABELS fuzz)
  endif()
  if(BAILEYS_FUZZ)
    add_executable(fuzz_${name} ${F_SOURCES})
    target_include_directories(fuzz_${name} SYSTEM PRIVATE ${_dir}/third_party)
    target_link_libraries(fuzz_${name} PRIVATE ${F_LIBS})
    target_compile_options(fuzz_${name} PRIVATE ${BAILEYS_FUZZ_COVERAGE_FLAGS})
    target_link_options(fuzz_${name} PRIVATE -fsanitize=fuzzer)
  endif()
endfunction()
