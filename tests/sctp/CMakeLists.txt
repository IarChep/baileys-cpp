# SCTP (src/sctp) tests, on the deterministic virtual network (vnet.h).
add_executable(sctp_tests test_vnet.cpp vnet.cpp)
target_include_directories(sctp_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(sctp_tests PRIVATE GTest::gtest_main)
target_include_directories(sctp_tests PRIVATE ${PROJECT_SOURCE_DIR}/src)
add_test(NAME sctp COMMAND sctp_tests)

# Against usrsctp (BAILEYS_SCTP_REFERENCE_TESTS): interop, differential, benchmarks.
if(BAILEYS_SCTP_REFERENCE_TESTS)
  add_executable(sctp_reference_tests test_usrsctp_reference.cpp reference/usrsctp_peer.cpp vnet.cpp)
  target_include_directories(sctp_reference_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${PROJECT_SOURCE_DIR}/src)
  target_link_libraries(sctp_reference_tests PRIVATE usrsctp GTest::gtest_main)
  add_test(NAME sctp_reference COMMAND sctp_reference_tests)
endif()

baileys_sanitizer_test_env()
