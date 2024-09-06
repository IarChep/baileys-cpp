cmake_minimum_required(VERSION 3.5)

project(BayleisCPP LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(Botan REQUIRED botan-2)

find_package(OpenSSL REQUIRED)

find_package(Protobuf REQUIRED)
include_directories(${Protobuf_INCLUDE_DIRS} ${Botan_INCLUDE_DIRS})
include_directories(${CMAKE_CURRENT_BINARY_DIR})
protobuf_generate_cpp(PROTO_SRCS PROTO_HDRS WAProto.proto WhisperTextProtocol.proto)

find_package(Boost REQUIRED COMPONENTS beast)

add_executable(BayleisCPP main.cpp ${PROTO_SRCS} ${PROTO_HDRS})

target_link_libraries(BayleisCPP PRIVATE OpenSSL::Crypto OpenSSL::SSL Boost::beast ${Protobuf_LIBRARIES} ${Botan_LIBRARIES})

install(TARGETS BayleisCPP
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
