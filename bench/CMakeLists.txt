# Networking comparisons against IXWebSocket (BAILEYS_BUILD_BENCH=ON; needs
# the test dependencies). See bench/README.md.
add_executable(wire_client wire_client.cpp)
target_link_libraries(wire_client PRIVATE baileys-cpp ixwebsocket ZLIB::ZLIB)

add_executable(net_bench net_bench.cpp)
target_link_libraries(net_bench PRIVATE baileys-cpp ixwebsocket ZLIB::ZLIB)

# Warnings on every target of this directory
get_property(_baileys_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(_t IN LISTS _baileys_targets)
  baileys_set_warnings(${_t})
endforeach()
