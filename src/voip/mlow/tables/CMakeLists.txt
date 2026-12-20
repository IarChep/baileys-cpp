# The MLow table generator on its own, for this machine: a cross build of baileys-cpp whose binaries
# cannot run here builds it through ExternalProject (../CMakeLists.txt) with the host compiler. The
# same sources and the same strict floating point as the target build (../strict_fp.cmake).
cmake_minimum_required(VERSION 3.20)
project(mlow_gen_tables_host CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
find_package(ZLIB REQUIRED)
include(${CMAKE_CURRENT_SOURCE_DIR}/../strict_fp.cmake)
add_executable(mlow_gen_tables gen_tables.cpp ../math.cpp ../range_coder.cpp)
target_include_directories(mlow_gen_tables PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../..)  # src/
target_link_libraries(mlow_gen_tables PRIVATE ZLIB::ZLIB)
mlow_strict_fp(mlow_gen_tables)
