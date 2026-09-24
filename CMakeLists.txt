cmake_minimum_required(VERSION 3.20)
project(baileys_cpp LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)  # for editor/clangd IntelliSense

include(FetchContent)
find_package(OpenSSL REQUIRED)
find_package(Protobuf REQUIRED)
find_package(ZLIB REQUIRED)  # WABinary: compressed stanzas
# protobuf >= 22 needs abseil symbols at link time; older system protobuf
# (e.g. Ubuntu 24.04's 3.21) has no abseil dependency.
find_package(absl QUIET)

FetchContent_Declare(json URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz)
FetchContent_Declare(ixwebsocket GIT_REPOSITORY https://github.com/machinezone/IXWebSocket GIT_TAG v11.4.5)
FetchContent_Declare(googletest URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.tar.gz)
set(USE_TLS ON CACHE BOOL "" FORCE)  # IXWebSocket TLS via OpenSSL
FetchContent_MakeAvailable(json ixwebsocket googletest)

include(cmake/BuildLibsignal.cmake)

# qrcodegen (single-file, Nayuki, MIT) — vendored under third_party/qrcodegen
add_library(qrcodegen third_party/qrcodegen/qrcodegen.cpp)
target_include_directories(qrcodegen PUBLIC third_party/qrcodegen)

enable_testing()

add_library(wa_common src/common.cpp src/crypto/cipher.cpp src/crypto/curve.cpp)
target_include_directories(wa_common PUBLIC src)
target_link_libraries(wa_common PUBLIC OpenSSL::Crypto libsignal::ffi)

# WABinary data layer: BinaryNode, token dictionaries, JID helpers
add_library(wa_binary src/binary/constants.cpp src/binary/jid.cpp
  src/binary/encode.cpp src/binary/decode.cpp)
target_include_directories(wa_binary PUBLIC src)
target_link_libraries(wa_binary PUBLIC wa_common ZLIB::ZLIB)

# WhatsApp protobuf schema -> generated at build time (not committed)
add_library(wa_proto STATIC)
protobuf_generate(TARGET wa_proto PROTOS proto/WAProto.proto
  IMPORT_DIRS proto LANGUAGE cpp)
target_link_libraries(wa_proto PUBLIC protobuf::libprotobuf)
if(absl_FOUND)
  target_link_libraries(wa_proto PUBLIC absl::log_internal_check_op)
endif()
# protobuf's own protobuf_generate strips IMPORT_DIRS (-> build/WAProto.pb.h);
# CMake's FindProtobuf version keeps the source subdir (-> build/proto/...).
target_include_directories(wa_proto PUBLIC ${CMAKE_CURRENT_BINARY_DIR}
  ${CMAKE_CURRENT_BINARY_DIR}/proto)

# Noise XX handshake + encrypted transport framing
add_library(wa_noise src/noise/noise_handler.cpp)
target_include_directories(wa_noise PUBLIC src)
target_link_libraries(wa_noise PUBLIC wa_common wa_proto)

# Auth credentials: init + JSON persistence
add_library(wa_auth src/auth/creds_init.cpp src/auth/creds_store.cpp)
target_include_directories(wa_auth PUBLIC src)
target_link_libraries(wa_auth PUBLIC wa_common nlohmann_json::nlohmann_json)

# Auth registration/login/QR/pairing
add_library(wa_validate src/auth/validate_connection.cpp)
target_include_directories(wa_validate PUBLIC src)
target_link_libraries(wa_validate PUBLIC wa_auth wa_binary wa_proto qrcodegen)

# Binary WebSocket client + WASocket orchestration
add_library(wa_socket src/socket/ws_client.cpp src/socket/socket.cpp src/socket/version.cpp)
target_include_directories(wa_socket PUBLIC src)
target_link_libraries(wa_socket PUBLIC wa_common wa_binary wa_noise wa_validate
  ixwebsocket qrcodegen)

# Example app: QR pairing + relogin
add_executable(baileys_cpp src/main.cpp)
target_link_libraries(baileys_cpp PRIVATE wa_socket qrcodegen)

# smoke test target (expanded in later tasks)
add_executable(test_curve tests/test_curve.cpp)
target_link_libraries(test_curve PRIVATE wa_common GTest::gtest_main)
add_test(NAME curve COMMAND test_curve)

add_executable(test_proto tests/test_proto.cpp)
target_link_libraries(test_proto PRIVATE wa_proto GTest::gtest_main)
add_test(NAME proto COMMAND test_proto)

add_executable(test_cipher tests/test_cipher.cpp)
target_link_libraries(test_cipher PRIVATE wa_common GTest::gtest_main)
add_test(NAME cipher COMMAND test_cipher)

add_executable(test_jid tests/test_jid.cpp)
target_link_libraries(test_jid PRIVATE wa_binary GTest::gtest_main)
add_test(NAME jid COMMAND test_jid)

add_executable(test_binary tests/test_binary.cpp)
target_link_libraries(test_binary PRIVATE wa_binary GTest::gtest_main)
add_test(NAME binary COMMAND test_binary)

add_executable(test_noise tests/test_noise.cpp)
target_link_libraries(test_noise PRIVATE wa_noise GTest::gtest_main)
add_test(NAME noise COMMAND test_noise)

add_executable(test_creds tests/test_creds.cpp)
target_link_libraries(test_creds PRIVATE wa_auth GTest::gtest_main)
add_test(NAME creds COMMAND test_creds)

add_executable(test_validate_connection tests/test_validate_connection.cpp)
target_link_libraries(test_validate_connection PRIVATE wa_validate GTest::gtest_main)
add_test(NAME validate COMMAND test_validate_connection)

# Offline end-to-end: fake WA server (server-side Noise XX + test cert root)
# drives connect -> QR -> pair-success -> 515 -> relogin -> success.
add_executable(test_e2e tests/test_e2e.cpp)
target_link_libraries(test_e2e PRIVATE wa_socket GTest::gtest_main)
add_test(NAME e2e COMMAND test_e2e)
set_tests_properties(e2e PROPERTIES TIMEOUT 120)
