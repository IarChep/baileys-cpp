cmake_minimum_required(VERSION 3.20)
project(baileys-cpp VERSION 0.1.0 LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)  # for editor/clangd IntelliSense

# Tests default ON only when this is the top-level project (not a subdirectory).
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(_baileys_top ON)
else()
  set(_baileys_top OFF)
endif()
option(BAILEYS_BUILD_TESTS "Build the unit/integration tests" ${_baileys_top})
option(BAILEYS_BUILD_EXAMPLES "Build the example programs (examples/)" ${_baileys_top})
option(BAILEYS_WITH_OPUS "Decode Ogg/Opus voice notes for their waveform (third_party/opus)" ON)
option(BAILEYS_WITH_GSTREAMER "Video thumbnails through GStreamer (utils::makeGStreamerVideoThumbnailer)" OFF)
option(BAILEYS_WITH_SODIUM "Curve25519 math (X25519, XEdDSA) through the system libsodium instead of Monocypher" OFF)
option(BAILEYS_SHARED "Build libbaileys-cpp as a shared library" OFF)
option(BAILEYS_WARNINGS "Compiler warnings for the library, tests and examples" ${_baileys_top})
option(BAILEYS_WERROR "Treat those warnings as errors (CI)" OFF)
option(BAILEYS_BUILD_BENCH "Build the networking benchmarks against IXWebSocket (bench/)" OFF)
option(BAILEYS_INSTALL "Generate install rules for the library and its headers" ${_baileys_top})
# The socket backend (src/net/sockets.h): posix, win32, symbian, or the path of
# your own implementation of that header (relative to the top-level source
# dir). Empty: by platform.
set(BAILEYS_NET_BACKEND "" CACHE STRING
  "Socket backend: posix, win32, symbian or a path to a .cpp implementing net/sockets.h")
if(BAILEYS_NET_BACKEND STREQUAL "")
  if(WIN32)
    set(BAILEYS_NET_BACKEND win32)
  elseif(SYMBIAN_TARGET_ARCH OR CMAKE_SYSTEM_NAME STREQUAL "Symbian")  # symbian-platform's toolchain sets the former
    set(BAILEYS_NET_BACKEND symbian)
  else()
    set(BAILEYS_NET_BACKEND posix)
  endif()
endif()
if(BAILEYS_NET_BACKEND MATCHES "^(posix|win32|symbian)$")
  set(_baileys_net_backend_src src/net/sockets_${BAILEYS_NET_BACKEND}.cpp)
else()
  get_filename_component(_baileys_net_backend_src "${BAILEYS_NET_BACKEND}" ABSOLUTE BASE_DIR "${CMAKE_SOURCE_DIR}")
  if(NOT EXISTS "${_baileys_net_backend_src}")
    message(FATAL_ERROR "BAILEYS_NET_BACKEND: no such file: ${BAILEYS_NET_BACKEND}")
  endif()
endif()
message(STATUS "baileys-cpp socket backend: ${BAILEYS_NET_BACKEND}")
if(BAILEYS_SHARED)
  # the bundled third-party archives end up inside the shared library
  set(CMAKE_POSITION_INDEPENDENT_CODE ON)
endif()

find_package(Protobuf REQUIRED)
find_package(ZLIB REQUIRED)  # WABinary: compressed stanzas
# protobuf >= 22 needs abseil symbols at link time; older system protobuf
# (e.g. Ubuntu 24.04's 3.21) has no abseil dependency.
find_package(absl QUIET)

# mbedtls, yyjson, monocypher, stb, opus, qrcodegen (examples), IXWebSocket +
# googletest (tests): submodules
# Warnings for our own targets (not third_party): baileys_set_warnings(target)
function(baileys_set_warnings target)
  if(NOT BAILEYS_WARNINGS)
    return()
  endif()
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /permissive-)
    if(BAILEYS_WERROR)
      target_compile_options(${target} PRIVATE /WX)
    endif()
  else()
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wnon-virtual-dtor
      -Wold-style-cast -Woverloaded-virtual -Wimplicit-fallthrough
      -Wno-missing-field-initializers)  # designated initializers leave the rest defaulted on purpose
    if(BAILEYS_WERROR)
      target_compile_options(${target} PRIVATE -Werror)
    endif()
  endif()
endfunction()

# mbedTLS configuration additions (threading): must be the same in every
# translation unit that sees mbedTLS structs, so it is set for all targets.
add_compile_definitions(MBEDTLS_USER_CONFIG_FILE="${CMAKE_CURRENT_SOURCE_DIR}/third_party/mbedtls_user_config.h")
# Sanitizer / fuzzing modes (tools/check.sh): set before third_party so the
# in-tree dependencies are instrumented too.
include(cmake/Sanitizers.cmake)
include(cmake/Fuzzing.cmake)
add_subdirectory(third_party)

# ------------------------------------------------------------------ library
# One library, libbaileys-cpp (static by default; -DBAILEYS_SHARED=ON for a
# shared one). Consumers: add_subdirectory() + link baileys::baileys-cpp, or
# install it (headers go to include/baileys-cpp/).

# WhatsApp protobuf schema -> generated at build time (not committed)
add_library(wa_proto OBJECT)
protobuf_generate(TARGET wa_proto PROTOS proto/WAProto.proto
  IMPORT_DIRS proto LANGUAGE cpp)
target_link_libraries(wa_proto PUBLIC protobuf::libprotobuf)
# protobuf's own protobuf_generate strips IMPORT_DIRS (-> build/WAProto.pb.h);
# CMake's FindProtobuf version keeps the source subdir (-> build/proto/...).
target_include_directories(wa_proto PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/proto>)

# SCTP for WebRTC data channels (VoIP's relay link). Its own library: it needs
# only mbedcrypto (no protobuf/zlib), so its tests run under MSan; linked into baileys-cpp.
set(_baileys_sctp_src src/sctp/crc32c.cpp src/sctp/wire.cpp src/sctp/cookie.cpp src/sctp/association.cpp
  src/sctp/tsn_tracker.cpp src/sctp/reassembly.cpp src/sctp/send_queue.cpp src/sctp/retransmit.cpp
  src/sctp/datachannel.cpp src/sctp/adapters.cpp)
add_library(baileys_sctp STATIC ${_baileys_sctp_src})
target_include_directories(baileys_sctp PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>)
set_target_properties(baileys_sctp PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_libraries(baileys_sctp PRIVATE mbedcrypto)  # cookie HMAC, CSPRNG
baileys_set_warnings(baileys_sctp)
baileys_integer_sanitize_sources(${_baileys_sctp_src})
add_subdirectory(src/voip/mlow)

set(BAILEYS_SOURCES
  # common: bytes/base64, JSON, logging, crypto primitives
  src/common.cpp src/json.cpp src/logger.cpp src/crypto/cipher.cpp src/crypto/curve.cpp
  # WABinary: nodes, token dictionaries, JIDs
  src/binary/constants.cpp src/binary/jid.cpp src/binary/encode.cpp src/binary/decode.cpp
  src/binary/node_utils.cpp
  # Noise XX handshake + transport framing
  src/noise/noise_handler.cpp
  # networking: TCP, proxies (agent/fetchAgent), TLS (mbedTLS)
  src/net/net.cpp ${_baileys_net_backend_src} src/net/tls.cpp
  # auth: creds, key store + auth folder, pre-keys, registration/login/pairing
  src/auth/creds_init.cpp src/auth/creds_store.cpp src/auth/keys.cpp src/auth/auth_state.cpp
  src/auth/prekeys.cpp src/auth/validate_connection.cpp
  # Signal protocol (libsignal-node port + Baileys' sender-key group cipher)
  src/signal/signal_crypto.cpp src/signal/protocol_address.cpp src/signal/keyhelper.cpp
  src/signal/session_record.cpp src/signal/session_builder.cpp src/signal/session_cipher.cpp
  src/signal/group/sender_key_state.cpp src/signal/group/group_cipher.cpp
  src/signal/lid_mapping.cpp src/signal/repository.cpp
  # Baileys Utils/*: message pipeline, media, app state, history, event buffer, ...
  src/types/types.cpp src/utils/generics.cpp src/utils/proto_json.cpp
  src/utils/decode_wa_message.cpp src/utils/process_message.cpp src/utils/message_retry_manager.cpp
  src/utils/group_metadata.cpp src/utils/tc_token.cpp src/utils/messages.cpp src/utils/reporting.cpp
  src/utils/media.cpp src/utils/http.cpp src/utils/chat_utils.cpp src/utils/history.cpp
  src/utils/business.cpp src/utils/image.cpp src/utils/video_thumbnail.cpp src/utils/audio.cpp src/utils/link_preview.cpp
  src/utils/event_buffer.cpp
  src/wam/encode.cpp src/wam/constants.cpp
  # the socket layers (makeWASocket)
  src/socket/ws_client.cpp src/socket/socket.cpp src/socket/version.cpp src/socket/usync.cpp
  src/socket/chats.cpp src/socket/groups.cpp src/socket/newsletter.cpp src/socket/mex.cpp
  src/socket/messages_send.cpp src/socket/messages_recv.cpp src/socket/business.cpp
  src/socket/communities.cpp
  src/socket/calls.cpp
  # VoIP calls (meowcaller / whatsapp-rust port): key schedule, media, signaling
  src/voip/keys.cpp src/voip/rtp.cpp src/voip/rtcp.cpp src/voip/stun.cpp src/voip/stanza.cpp src/voip/codec.cpp
  src/voip/dtls.cpp src/voip/relay.cpp src/voip/call.cpp src/voip/media.cpp
  src/voip/audio_io.cpp src/voip/h264.cpp)
# Written for the integer sanitizers: intended wraps go through utils/wrapping.h.
baileys_integer_sanitize_sources(src/voip/keys.cpp src/voip/rtp.cpp src/voip/rtcp.cpp src/voip/stun.cpp src/voip/stanza.cpp
  src/voip/codec.cpp src/voip/media.cpp src/voip/h264.cpp)

if(BAILEYS_SHARED)
  add_library(baileys-cpp SHARED ${BAILEYS_SOURCES} $<TARGET_OBJECTS:wa_proto>)
else()
  add_library(baileys-cpp STATIC ${BAILEYS_SOURCES} $<TARGET_OBJECTS:wa_proto>)
endif()
add_library(baileys::baileys-cpp ALIAS baileys-cpp)
baileys_set_warnings(baileys-cpp)
set_target_properties(baileys-cpp PROPERTIES OUTPUT_NAME baileys-cpp)
target_include_directories(baileys-cpp PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/proto>
  $<INSTALL_INTERFACE:include/baileys-cpp>)
target_link_libraries(baileys-cpp
  PUBLIC protobuf::libprotobuf yyjson
  PRIVATE mbedtls mbedx509 mbedcrypto monocypher ZLIB::ZLIB stb baileys_sctp baileys_mlow)
# Video thumbnails: Media Foundation on Windows, GStreamer when asked for.
if(WIN32)
  target_sources(baileys-cpp PRIVATE src/utils/video_thumbnail_mf.cpp)
  target_link_libraries(baileys-cpp PRIVATE mfplat mfreadwrite mfuuid shlwapi ole32)
endif()
if(BAILEYS_NET_BACKEND STREQUAL "symbian")
  # ESOCK (esock), its TCP/IP types (insock) and EUSER. symbian-platform
  # declares them as imported targets; with another SDK, link esock.lib and
  # insock.lib from the application's own build.
  if(TARGET Symbian::SocketServer)
    target_link_libraries(baileys-cpp PRIVATE Symbian::SocketServer Symbian::Internet Symbian::EUser)
  else()
    message(STATUS "baileys-cpp: link esock and insock into the application (no Symbian::SocketServer target)")
  endif()
endif()
if(WIN32)  # Winsock: the win32 backend, and the tests use it directly
  target_link_libraries(baileys-cpp PUBLIC ws2_32)
  target_link_libraries(baileys-cpp PRIVATE advapi32)  # the key files' DACL (auth/keys.cpp)
endif()
# MinGW compilers predefine the macro WIN32, and WAProto has an enum value of
# that name: the generated WAProto.pb.cc is compiled without it. Everything
# else includes WAProto.pb.h through src/wa_proto.h, which sets it aside.
if(MINGW)
  target_compile_options(wa_proto PRIVATE -UWIN32)
endif()
if(BAILEYS_WITH_GSTREAMER)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(GST REQUIRED IMPORTED_TARGET gstreamer-1.0 gstreamer-app-1.0 gstreamer-video-1.0)
  target_sources(baileys-cpp PRIVATE src/utils/video_thumbnail_gstreamer.cpp)
  target_link_libraries(baileys-cpp PRIVATE PkgConfig::GST)
  target_compile_definitions(baileys-cpp PRIVATE BAILEYS_HAS_GSTREAMER=1)
endif()
if(BAILEYS_WITH_SODIUM)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium>=1.0.18)
  target_link_libraries(baileys-cpp PRIVATE PkgConfig::SODIUM)
  set_source_files_properties(src/crypto/curve.cpp PROPERTIES COMPILE_DEFINITIONS BAILEYS_HAS_SODIUM=1)
endif()
if(absl_FOUND)
  # A shared libprotobuf does not re-export its abseil dependencies, so link
  # the ones our code (generated code, util/json_util's absl::Status) uses.
  foreach(lib log_internal_check_op log_internal_message status statusor strings)
    if(TARGET absl::${lib})
      target_link_libraries(baileys-cpp PUBLIC absl::${lib})
    endif()
  endforeach()
endif()
if(BAILEYS_WITH_OPUS)
  target_link_libraries(baileys-cpp PRIVATE opus)
  target_compile_definitions(baileys-cpp PRIVATE BAILEYS_HAS_OPUS=1)
endif()

if(BAILEYS_INSTALL)
  include(GNUInstallDirs)
  install(TARGETS baileys-cpp baileys_sctp baileys_mlow
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  install(DIRECTORY src/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/baileys-cpp FILES_MATCHING PATTERN "*.h")
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/WAProto.pb.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/baileys-cpp
    OPTIONAL)
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/proto/WAProto.pb.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/baileys-cpp
    OPTIONAL)
  install(FILES third_party/yyjson/src/yyjson.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/baileys-cpp)
endif()

# ------------------------------------------------------------------ examples
if(BAILEYS_BUILD_EXAMPLES)
  add_subdirectory(examples)
endif()
if(BAILEYS_BUILD_BENCH)
  if(NOT BAILEYS_BUILD_TESTS)
    message(FATAL_ERROR "BAILEYS_BUILD_BENCH needs BAILEYS_BUILD_TESTS (IXWebSocket)")
  endif()
  add_subdirectory(bench)
endif()

# Reference SCTP stack for src/sctp's interop/differential tests and
# benchmarks (never linked into the library): usrsctp, fetched at a pinned commit.
option(BAILEYS_SCTP_REFERENCE_TESTS "Test and benchmark src/sctp against usrsctp (fetches it)" OFF)
if(BAILEYS_SCTP_REFERENCE_TESTS)
  include(FetchContent)
  set(sctp_build_programs OFF CACHE BOOL "" FORCE)
  set(sctp_werror OFF CACHE BOOL "" FORCE)
  set(sctp_debug OFF CACHE BOOL "" FORCE)
  set(sctp_inet OFF CACHE BOOL "" FORCE)
  set(sctp_inet6 OFF CACHE BOOL "" FORCE)
  set(sctp_build_shared_lib OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(usrsctp
    GIT_REPOSITORY https://github.com/sctplab/usrsctp.git
    GIT_TAG c625e21950600460cb5c6075616eb1622df2b06a  # 0.9.5.0+, 2026-10-07
    EXCLUDE_FROM_ALL SYSTEM)
  FetchContent_MakeAvailable(usrsctp)
endif()

if(BAILEYS_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
