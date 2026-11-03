# SCTP (src/sctp) tests, on the deterministic virtual network (vnet.h).
# Links baileys_sctp only (no protobuf/zlib): MSan-safe.
add_executable(sctp_tests test_vnet.cpp test_sctp_wire.cpp test_sctp_assoc.cpp test_sctp_data.cpp test_sctp_cc.cpp test_sctp_ext.cpp test_sctp_datachannel.cpp vnet.cpp packet_script.cpp
  etsi/as_tests.cpp etsi/at_tests.cpp etsi/imh_tests.cpp etsi/dm_tests.cpp etsi/e_tests.cpp etsi/data_tests.cpp etsi/rt_fh_tests.cpp)
target_include_directories(sctp_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(sctp_tests PRIVATE baileys_sctp GTest::gtest_main)
add_test(NAME sctp COMMAND sctp_tests)

# Counts every heap allocation with a global operator new, which sanitizers own.
if(NOT BAILEYS_SANITIZE)
  add_executable(sctp_alloc_tests test_sctp_alloc.cpp)
  target_include_directories(sctp_alloc_tests PRIVATE ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(sctp_alloc_tests PRIVATE baileys_sctp GTest::gtest_main)
  add_test(NAME sctp_alloc COMMAND sctp_alloc_tests)
endif()

# Against usrsctp (BAILEYS_SCTP_REFERENCE_TESTS): interop, differential, benchmarks.
if(BAILEYS_SCTP_REFERENCE_TESTS)
  add_executable(sctp_reference_tests test_usrsctp_reference.cpp reference/usrsctp_peer.cpp vnet.cpp)
  target_include_directories(sctp_reference_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(sctp_reference_tests PRIVATE baileys_sctp usrsctp GTest::gtest_main)
  add_test(NAME sctp_reference COMMAND sctp_reference_tests)
endif()

baileys_sanitizer_test_env()
