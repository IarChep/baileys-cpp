# Fuzz targets. A target is one source with LLVMFuzzerTestOneInput (and
# optionally LLVMFuzzerInitialize); baileys_add_fuzz_target(<name> SOURCES ...
# [LIBS ...]) builds it twice:
#   fuzz_replay_<name>  any compiler, registered in ctest: runs every file in
#                       tests/fuzz/corpus/<name>/ and tests/fuzz/regressions/<name>/
#   fuzz_<name>         libFuzzer binary, with BAILEYS_FUZZ=ON (Clang + ASan/UBSan)
# EXPECT_CRASH <file>: the replay must crash on <file> (the planted-bug canary).

option(BAILEYS_FUZZ "Build libFuzzer binaries for tests/fuzz (Clang, with BAILEYS_SANITIZE=address,undefined)" OFF)

if(BAILEYS_FUZZ)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "BAILEYS_FUZZ needs Clang (libFuzzer)")
  endif()
  if(NOT BAILEYS_SANITIZE STREQUAL "address,undefined")
    message(FATAL_ERROR "BAILEYS_FUZZ needs BAILEYS_SANITIZE=address,undefined")
  endif()
  # Coverage feedback for everything the targets call into.
  add_compile_options(-fsanitize=fuzzer-no-link)
endif()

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
    target_link_options(fuzz_${name} PRIVATE -fsanitize=fuzzer)
  endif()
endfunction()
