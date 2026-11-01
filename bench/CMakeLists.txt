# Benchmarks (BAILEYS_BUILD_BENCH=ON; needs the test dependencies). See
# bench/README.md.
add_executable(wire_client wire_client.cpp)
target_link_libraries(wire_client PRIVATE baileys-cpp ixwebsocket ZLIB::ZLIB)

add_executable(net_bench net_bench.cpp)
target_link_libraries(net_bench PRIVATE baileys-cpp ixwebsocket ZLIB::ZLIB)

# CPU cost of bulk paths (app-state snapshot, media crypto, WABinary).
add_executable(micro_bench micro_bench.cpp)
target_link_libraries(micro_bench PRIVATE baileys-cpp)

# The whole library against the E2E tests' fake WhatsApp server.
add_executable(load_bench load_bench.cpp)
target_include_directories(load_bench PRIVATE ${PROJECT_SOURCE_DIR}/tests)
target_link_libraries(load_bench PRIVATE baileys-cpp ixwebsocket ZLIB::ZLIB GTest::gtest)

# src/sctp against usrsctp: CPU, memory (needs BAILEYS_SCTP_REFERENCE_TESTS).
if(BAILEYS_SCTP_REFERENCE_TESTS)
  add_executable(sctp_bench sctp_bench.cpp ${PROJECT_SOURCE_DIR}/tests/sctp/reference/usrsctp_peer.cpp)
  target_include_directories(sctp_bench PRIVATE ${PROJECT_SOURCE_DIR}/tests/sctp ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(sctp_bench PRIVATE baileys_sctp usrsctp)
endif()

# Warnings on every target of this directory
get_property(_baileys_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(_t IN LISTS _baileys_targets)
  baileys_set_warnings(${_t})
endforeach()
