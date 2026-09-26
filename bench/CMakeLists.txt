# Networking comparisons against IXWebSocket (BAILEYS_BUILD_BENCH=ON; needs
# the test dependencies). See bench/README.md.
add_executable(wire_client wire_client.cpp)
target_link_libraries(wire_client PRIVATE baileys-cpp ixwebsocket ZLIB::ZLIB)

add_executable(net_bench net_bench.cpp)
target_link_libraries(net_bench PRIVATE baileys-cpp ixwebsocket ZLIB::ZLIB)
