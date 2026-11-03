# MLow (src/voip/mlow): bit-exact against the WASM-oracle corpus and, when built, whatsapp-rust.
# BAILEYS_MLOW_FIXTURES fetches the corpus (9 MB, every file pinned by SHA-256) at configure
# time; BAILEYS_MLOW_FIXTURES_DIR takes it from a local copy. Without it the tests skip.
option(BAILEYS_MLOW_FIXTURES "Fetch the MLow test corpus" OFF)
set(BAILEYS_MLOW_FIXTURES_DIR "" CACHE PATH "Local copy of the MLow test corpus")
set(MLOW_FIXTURE_DIR ${CMAKE_CURRENT_BINARY_DIR}/fixtures)
if(BAILEYS_MLOW_FIXTURES OR BAILEYS_MLOW_FIXTURES_DIR)
  include(${CMAKE_CURRENT_SOURCE_DIR}/fetch_fixtures.cmake)
endif()

find_library(BAILEYS_ZSTD_LIBRARY zstd)
if(NOT BAILEYS_ZSTD_LIBRARY)
  message(STATUS "baileys-cpp: libzstd not found, MLow tests not built")
  return()
endif()

add_executable(mlow_tests test_mlow_fixtures.cpp test_mlow_math.cpp test_mlow_range_coder.cpp test_mlow_tables.cpp test_mlow_packet.cpp test_mlow_decoder_parts.cpp test_mlow_decoder.cpp test_mlow_analysis.cpp test_mlow_encoder.cpp test_mlow_diff.cpp fixtures.cpp rust_ref.cpp)
target_include_directories(mlow_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/src)
target_compile_definitions(mlow_tests PRIVATE WA_MLOW_FIXTURE_DIR="${MLOW_FIXTURE_DIR}")
target_link_libraries(mlow_tests PRIVATE baileys_mlow yyjson ${BAILEYS_ZSTD_LIBRARY} mbedcrypto GTest::gtest_main)
add_test(NAME mlow COMMAND mlow_tests)
if(NOT BAILEYS_SANITIZE)  # sanitizers replace operator new
  add_executable(mlow_alloc_tests test_mlow_alloc.cpp)
  target_link_libraries(mlow_alloc_tests PRIVATE baileys_mlow GTest::gtest_main)
  add_test(NAME mlow_alloc COMMAND mlow_alloc_tests)
endif()

# bench/mlow_bench.cpp: ours against the harness (bench/README.md). Not a test.
add_executable(mlow_bench ${PROJECT_SOURCE_DIR}/bench/mlow_bench.cpp fixtures.cpp rust_ref.cpp)
target_include_directories(mlow_bench PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(mlow_bench PRIVATE WA_MLOW_FIXTURE_DIR="${MLOW_FIXTURE_DIR}")
target_link_libraries(mlow_bench PRIVATE baileys_mlow yyjson ${BAILEYS_ZSTD_LIBRARY})

# whatsapp-rust's codec as the differential reference: builds third-party Rust with cargo.
option(BAILEYS_MLOW_RUST_REFERENCE "Build the Rust MLow reference harness (tests/voip/mlow_ref)" OFF)
if(BAILEYS_MLOW_RUST_REFERENCE)
  set(_ref_dir ${CMAKE_CURRENT_SOURCE_DIR}/../mlow_ref)
  set(_ref_bin ${CMAKE_CURRENT_BINARY_DIR}/mlow_ref_target/release/mlow_ref)
  add_custom_command(OUTPUT ${_ref_bin}
    COMMAND cargo build --release --locked --target-dir ${CMAKE_CURRENT_BINARY_DIR}/mlow_ref_target
    WORKING_DIRECTORY ${_ref_dir}
    DEPENDS ${_ref_dir}/Cargo.toml ${_ref_dir}/Cargo.lock ${_ref_dir}/src/main.rs
    COMMENT "Building the Rust MLow reference harness")
  add_custom_target(mlow_ref DEPENDS ${_ref_bin})
  add_dependencies(mlow_tests mlow_ref)
  target_compile_definitions(mlow_tests PRIVATE WA_MLOW_REF_BIN="${_ref_bin}")
  add_dependencies(mlow_bench mlow_ref)
  target_compile_definitions(mlow_bench PRIVATE WA_MLOW_REF_BIN="${_ref_bin}")
  # Differential fuzzing against the harness (tests/fuzz/README.md).
  foreach(_kind decode encode)
    baileys_add_fuzz_target(mlow_diff_${_kind} SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/fuzz_mlow_diff.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/rust_ref.cpp LIBS baileys_mlow)
    foreach(_t fuzz_replay_mlow_diff_${_kind} fuzz_mlow_diff_${_kind})
      if(TARGET ${_t})
        add_dependencies(${_t} mlow_ref)
        target_compile_definitions(${_t} PRIVATE WA_MLOW_REF_BIN="${_ref_bin}")
        if(_kind STREQUAL "decode")
          target_compile_definitions(${_t} PRIVATE MLOW_DIFF_DECODE)
        endif()
      endif()
    endforeach()
  endforeach()
endif()

baileys_sanitizer_test_env()
