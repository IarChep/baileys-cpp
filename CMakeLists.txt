cmake_minimum_required(VERSION 3.20)
project(baileys_cpp LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)  # for editor/clangd IntelliSense

include(FetchContent)
find_package(Protobuf REQUIRED)
find_package(ZLIB REQUIRED)  # WABinary: compressed stanzas
# protobuf >= 22 needs abseil symbols at link time; older system protobuf
# (e.g. Ubuntu 24.04's 3.21) has no abseil dependency.
find_package(absl QUIET)

# mbedTLS (3.6 LTS) is the only crypto/TLS library: AES, SHA, HMAC, HKDF, RNG
# for our code and TLS for IXWebSocket. It is small enough for mobile targets.
FetchContent_Declare(mbedtls GIT_REPOSITORY https://github.com/Mbed-TLS/mbedtls
  GIT_TAG v3.6.7 GIT_SHALLOW TRUE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)    # mbedtls: no self-tests
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)   # mbedtls: no sample programs
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(mbedtls)

# yyjson (C99, MIT): creds.json and the Signal session / sender-key records.
FetchContent_Declare(yyjson GIT_REPOSITORY https://github.com/ibireme/yyjson
  GIT_TAG 0.13.0 GIT_SHALLOW TRUE)
set(YYJSON_INSTALL OFF CACHE BOOL "" FORCE)
FetchContent_Declare(ixwebsocket GIT_REPOSITORY https://github.com/machinezone/IXWebSocket GIT_TAG v11.4.5)
FetchContent_Declare(googletest GIT_REPOSITORY https://github.com/google/googletest
  GIT_TAG v1.15.2 GIT_SHALLOW TRUE)
# IXWebSocket TLS through the mbedTLS targets above. Its FindMbedTLS only
# searches the system, so hand it the in-tree targets (MBEDTLS_FOUND skips it).
set(USE_TLS ON CACHE BOOL "" FORCE)
set(USE_MBED_TLS ON CACHE BOOL "" FORCE)
set(IXWEBSOCKET_INSTALL OFF CACHE BOOL "" FORCE)  # we only link it in-tree
set(MBEDTLS_FOUND TRUE)
set(MBEDTLS_INCLUDE_DIRS ${mbedtls_SOURCE_DIR}/include)
set(MBEDTLS_LIBRARIES mbedtls mbedx509 mbedcrypto)
FetchContent_MakeAvailable(yyjson ixwebsocket googletest)
target_compile_definitions(ixwebsocket PRIVATE IXWEBSOCKET_USE_MBED_TLS_MIN_VERSION_3)

# Monocypher (CC0/BSD-2, vendored): Curve25519 field/group arithmetic under
# our X25519 + XEdDSA implementation (src/crypto/curve.cpp).
add_library(monocypher STATIC third_party/monocypher/monocypher.c)
target_include_directories(monocypher PUBLIC third_party/monocypher)
set_target_properties(monocypher PROPERTIES POSITION_INDEPENDENT_CODE ON)

# qrcodegen (single-file, Nayuki, MIT) — vendored under third_party/qrcodegen
add_library(qrcodegen third_party/qrcodegen/qrcodegen.cpp)
target_include_directories(qrcodegen PUBLIC third_party/qrcodegen)

enable_testing()

add_library(wa_common src/common.cpp src/json.cpp src/crypto/cipher.cpp src/crypto/curve.cpp)
target_include_directories(wa_common PUBLIC src)
target_link_libraries(wa_common PUBLIC mbedcrypto monocypher yyjson)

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
target_link_libraries(wa_auth PUBLIC wa_common)

# Signal protocol (C++ port of libsignal-node + Baileys' sender-key group cipher)
add_library(wa_signal
  src/signal/signal_crypto.cpp src/signal/protocol_address.cpp src/signal/keyhelper.cpp
  src/signal/session_record.cpp src/signal/session_builder.cpp src/signal/session_cipher.cpp
  src/signal/group/sender_key_state.cpp src/signal/group/group_cipher.cpp)
target_include_directories(wa_signal PUBLIC src)
target_link_libraries(wa_signal PUBLIC wa_common wa_proto)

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

# Signal port: byte-exact vectors from libsignal-node / Baileys (tests/interop)
# plus C++<->C++ sessions and groups.
add_executable(test_signal tests/test_signal.cpp)
target_link_libraries(test_signal PRIVATE wa_signal GTest::gtest_main)
target_compile_definitions(test_signal PRIVATE WA_INTEROP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/interop")
add_test(NAME signal COMMAND test_signal)

# Live interop against the JS reference stack (skips without node + npm ci).
add_executable(test_signal_interop tests/test_signal_interop.cpp)
target_link_libraries(test_signal_interop PRIVATE wa_signal GTest::gtest_main)
target_compile_definitions(test_signal_interop PRIVATE WA_INTEROP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/interop")
add_test(NAME signal_interop COMMAND test_signal_interop)
set_tests_properties(signal_interop PROPERTIES TIMEOUT 120)
