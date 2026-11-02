# Built when BAILEYS_BUILD_TESTS=ON (default for a top-level build).

# MSan needs every linked object instrumented; the system protobuf/zlib the
# library links are not, so a memory-sanitizer build has only the tests that
# avoid them (the canaries, and the MSan-safe sets added by later modules).
if(BAILEYS_SANITIZE STREQUAL "memory")
  add_executable(sanitizer_canaries sanitizer_canaries.cpp sanitizer_canary_integer.cpp)
  add_test(NAME canary_uninit COMMAND sanitizer_canaries uninit)
  set_tests_properties(canary_uninit PROPERTIES
    PASS_REGULAR_EXPRESSION "MemorySanitizer: use-of-uninitialized-value" LABELS canary)
  add_subdirectory(fuzz)
  baileys_sanitizer_test_env()
  return()
endif()


add_executable(test_sockets test_sockets.cpp)
target_link_libraries(test_sockets PRIVATE baileys-cpp GTest::gtest_main)
add_test(NAME sockets COMMAND test_sockets)

add_executable(test_files test_files.cpp)
target_link_libraries(test_files PRIVATE baileys-cpp GTest::gtest_main)
add_test(NAME files COMMAND test_files)

add_executable(test_curve test_curve.cpp)
target_link_libraries(test_curve PRIVATE baileys-cpp GTest::gtest_main)
add_test(NAME curve COMMAND test_curve)

add_executable(test_proto test_proto.cpp)
target_link_libraries(test_proto PRIVATE baileys-cpp GTest::gtest_main)
add_test(NAME proto COMMAND test_proto)

add_executable(test_cipher test_cipher.cpp)
target_link_libraries(test_cipher PRIVATE baileys-cpp GTest::gtest_main)
add_test(NAME cipher COMMAND test_cipher)

add_executable(test_jid test_jid.cpp)
target_link_libraries(test_jid PRIVATE baileys-cpp GTest::gtest_main)
add_test(NAME jid COMMAND test_jid)

add_executable(test_result test_result.cpp)
target_link_libraries(test_result PRIVATE baileys-cpp GTest::gtest_main)
add_test(NAME result COMMAND test_result)

add_executable(test_binary test_binary.cpp)
target_link_libraries(test_binary PRIVATE baileys-cpp ZLIB::ZLIB GTest::gtest_main)
add_test(NAME binary COMMAND test_binary)

add_executable(test_noise test_noise.cpp)
target_link_libraries(test_noise PRIVATE baileys-cpp GTest::gtest_main)
add_test(NAME noise COMMAND test_noise)

add_executable(test_creds test_creds.cpp)
target_link_libraries(test_creds PRIVATE baileys-cpp GTest::gtest_main)
add_test(NAME creds COMMAND test_creds)

add_executable(test_validate_connection test_validate_connection.cpp)
target_link_libraries(test_validate_connection PRIVATE baileys-cpp GTest::gtest_main)
add_test(NAME validate COMMAND test_validate_connection)

# Offline end-to-end: fake WA server (server-side Noise XX + test cert root)
# drives connect -> QR -> pair-success -> 515 -> relogin -> success.
add_executable(test_e2e test_e2e.cpp)
target_link_libraries(test_e2e PRIVATE baileys-cpp ixwebsocket mbedtls mbedx509 mbedcrypto ZLIB::ZLIB
  GTest::gtest_main)  # fake server, test proxies
add_test(NAME e2e COMMAND test_e2e)
set_tests_properties(e2e PROPERTIES TIMEOUT 120)

# Signal port: byte-exact vectors from libsignal-node / Baileys (tests/interop)
# plus C++<->C++ sessions and groups.
add_executable(test_signal test_signal.cpp)
target_link_libraries(test_signal PRIVATE baileys-cpp GTest::gtest_main)
target_compile_definitions(test_signal PRIVATE WA_INTEROP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/interop")
add_test(NAME signal COMMAND test_signal)

if(NOT WIN32)  # needs fork() and node: POSIX hosts only
# Live interop against the JS reference stack (skips without node + npm ci).
add_executable(test_signal_interop test_signal_interop.cpp)
target_link_libraries(test_signal_interop PRIVATE baileys-cpp GTest::gtest_main)
target_compile_definitions(test_signal_interop PRIVATE WA_INTEROP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/interop")
add_test(NAME signal_interop COMMAND test_signal_interop)
set_tests_properties(signal_interop PROPERTIES TIMEOUT 120)
endif()

# Auth state: Baileys-compatible auth folder, key store, transactions, pre-keys.
add_executable(test_auth_state test_auth_state.cpp)
target_link_libraries(test_auth_state PRIVATE baileys-cpp GTest::gtest_main)
target_compile_definitions(test_auth_state PRIVATE WA_INTEROP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/interop")
add_test(NAME auth_state COMMAND test_auth_state)

# M2b: USync, LID mapping, Signal repository (jid-level API, Baileys addressing).
add_executable(test_repository test_repository.cpp)
target_link_libraries(test_repository PRIVATE baileys-cpp GTest::gtest_main)
target_compile_definitions(test_repository PRIVATE WA_INTEROP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/interop")
add_test(NAME repository COMMAND test_repository)

# M2c: message pipeline (decode/decrypt, acks, processMessage, retries) vs Baileys vectors.
add_executable(test_messages test_messages.cpp)
target_link_libraries(test_messages PRIVATE baileys-cpp GTest::gtest_main)
target_compile_definitions(test_messages PRIVATE WA_INTEROP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/interop")
add_test(NAME messages COMMAND test_messages)

# M3: media keys, encryption, ranged decryption, media retry vs Baileys vectors.
add_executable(test_media test_media.cpp)
target_link_libraries(test_media PRIVATE baileys-cpp stb GTest::gtest_main)  # stb: decodes thumbnails
target_compile_definitions(test_media PRIVATE WA_INTEROP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/interop")
if(BAILEYS_WITH_OPUS)  # encodes a test voice note
  target_link_libraries(test_media PRIVATE opus)
  target_compile_definitions(test_media PRIVATE BAILEYS_HAS_OPUS=1)
endif()
add_test(NAME media COMMAND test_media)

# M4: app-state sync (LTHash, patches, snapshots, chat modifications, sync
# actions) and history processing vs Baileys vectors.
add_executable(test_appstate test_appstate.cpp)
target_link_libraries(test_appstate PRIVATE baileys-cpp GTest::gtest_main)
target_compile_definitions(test_appstate PRIVATE WA_INTEROP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/interop")
add_test(NAME appstate COMMAND test_appstate)

# Networking: HTTP/WebSocket clients, TLS verification, HTTP CONNECT / SOCKS
# proxies, against local servers (IXWebSocket's WebSocket server + test ones).
add_executable(test_net test_net.cpp)
target_link_libraries(test_net PRIVATE baileys-cpp ixwebsocket mbedtls mbedx509 mbedcrypto ZLIB::ZLIB GTest::gtest_main)
add_test(NAME net COMMAND test_net)
set_tests_properties(net PROPERTIES TIMEOUT 120)

# Warnings on every target of this directory
get_property(_baileys_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(_t IN LISTS _baileys_targets)
  baileys_set_warnings(${_t})
endforeach()

add_subdirectory(voip/mlow)

# VoIP: key schedule, RTP/RTCP, STUN, call stanzas (src/voip), against the
# meowcaller / whatsapp-rust vectors in voip/vectors.
add_executable(test_voip_keys voip/test_voip_keys.cpp)
target_link_libraries(test_voip_keys PRIVATE baileys-cpp GTest::gtest_main)
target_compile_definitions(test_voip_keys PRIVATE WA_VOIP_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/voip/vectors")
baileys_integer_sanitize_sources(voip/test_voip_keys.cpp)
add_test(NAME voip_keys COMMAND test_voip_keys)
add_executable(test_voip_rtp voip/test_voip_rtp.cpp)
target_link_libraries(test_voip_rtp PRIVATE baileys-cpp GTest::gtest_main)
target_compile_definitions(test_voip_rtp PRIVATE WA_VOIP_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/voip/vectors")
baileys_integer_sanitize_sources(voip/test_voip_rtp.cpp)
add_test(NAME voip_rtp COMMAND test_voip_rtp)
add_executable(test_voip_rtcp voip/test_voip_rtcp.cpp)
target_link_libraries(test_voip_rtcp PRIVATE baileys-cpp GTest::gtest_main)
target_compile_definitions(test_voip_rtcp PRIVATE WA_VOIP_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/voip/vectors")
baileys_integer_sanitize_sources(voip/test_voip_rtcp.cpp)
add_test(NAME voip_rtcp COMMAND test_voip_rtcp)
add_executable(test_voip_stun voip/test_voip_stun.cpp)
target_link_libraries(test_voip_stun PRIVATE baileys-cpp GTest::gtest_main)
target_compile_definitions(test_voip_stun PRIVATE WA_VOIP_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/voip/vectors")
baileys_integer_sanitize_sources(voip/test_voip_stun.cpp)
add_test(NAME voip_stun COMMAND test_voip_stun)
add_executable(test_voip_stanza voip/test_voip_stanza.cpp)
target_link_libraries(test_voip_stanza PRIVATE baileys-cpp GTest::gtest_main)
baileys_integer_sanitize_sources(voip/test_voip_stanza.cpp)
add_test(NAME voip_stanza COMMAND test_voip_stanza)
add_executable(test_voip_codec voip/test_voip_codec.cpp)
target_link_libraries(test_voip_codec PRIVATE baileys-cpp GTest::gtest_main)
if(BAILEYS_WITH_OPUS)
  target_compile_definitions(test_voip_codec PRIVATE BAILEYS_HAS_OPUS=1)
endif()
baileys_integer_sanitize_sources(voip/test_voip_codec.cpp)
add_test(NAME voip_codec COMMAND test_voip_codec)
add_executable(test_voip_relay voip/test_voip_relay.cpp)
target_link_libraries(test_voip_relay PRIVATE baileys-cpp GTest::gtest_main)
target_include_directories(test_voip_relay PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})  # socket_compat.h
add_test(NAME voip_relay COMMAND test_voip_relay)
add_executable(test_voip_call voip/test_voip_call.cpp)
target_link_libraries(test_voip_call PRIVATE baileys-cpp ixwebsocket GTest::gtest_main)  # fake server
target_include_directories(test_voip_call PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME voip_call COMMAND test_voip_call)
set_tests_properties(voip_call PROPERTIES TIMEOUT 120)
add_executable(test_voip_h264 voip/test_voip_h264.cpp)
target_link_libraries(test_voip_h264 PRIVATE baileys-cpp GTest::gtest_main)
target_compile_definitions(test_voip_h264 PRIVATE WA_VOIP_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/voip/vectors")
baileys_integer_sanitize_sources(voip/test_voip_h264.cpp)
add_test(NAME voip_h264 COMMAND test_voip_h264)
add_executable(test_voip_media voip/test_voip_media.cpp)
target_link_libraries(test_voip_media PRIVATE baileys-cpp GTest::gtest_main)
target_include_directories(test_voip_media PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})  # socket_compat.h
add_test(NAME voip_media COMMAND test_voip_media)
set_tests_properties(voip_media PROPERTIES TIMEOUT 300)

# ------------------------------------------------------- runtime safety
add_executable(test_wrapping test_wrapping.cpp)
target_link_libraries(test_wrapping PRIVATE baileys-cpp GTest::gtest_main)
baileys_integer_sanitize_sources(test_wrapping.cpp)
add_test(NAME wrapping COMMAND test_wrapping)

# Sanitizer canaries (cmake/Sanitizers.cmake): each mode must catch its
# planted bug, otherwise the instrumented build is not what it claims to be.
if(BAILEYS_SANITIZE)
  add_executable(sanitizer_canaries sanitizer_canaries.cpp sanitizer_canary_integer.cpp)
  baileys_integer_sanitize_sources(sanitizer_canary_integer.cpp)
  set(_canaries "")
  if(BAILEYS_SANITIZE MATCHES "address")
    list(APPEND _canaries "heap-overflow|AddressSanitizer: heap-buffer-overflow")
  endif()
  if(BAILEYS_SANITIZE MATCHES "undefined")
    list(APPEND _canaries "signed-overflow|signed integer overflow"
                          "float-cast|is outside the range of representable values")
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
      list(APPEND _canaries "unsigned-wrap|unsigned integer overflow")
    endif()
  endif()
  if(BAILEYS_SANITIZE MATCHES "thread")
    list(APPEND _canaries "race|ThreadSanitizer: data race")
  endif()
  foreach(_c IN LISTS _canaries)
    string(REPLACE "|" ";" _parts "${_c}")
    list(GET _parts 0 _mode)
    list(GET _parts 1 _regex)
    add_test(NAME canary_${_mode} COMMAND sanitizer_canaries ${_mode})
    set_tests_properties(canary_${_mode} PROPERTIES PASS_REGULAR_EXPRESSION "${_regex}" LABELS canary)
  endforeach()
endif()

add_subdirectory(fuzz)
add_subdirectory(sctp)
baileys_sanitizer_test_env()
