cmake_minimum_required(VERSION 3.20)
project(baileys_cpp LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)  # for editor/clangd IntelliSense

# Tests default ON only when this is the top-level project (not a subdirectory).
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(_baileys_top ON)
else()
  set(_baileys_top OFF)
endif()
option(BAILEYS_BUILD_TESTS "Build the unit/integration tests" ${_baileys_top})
option(BAILEYS_WITH_OPUS "Decode Ogg/Opus voice notes for their waveform (third_party/opus)" ON)

find_package(Protobuf REQUIRED)
find_package(ZLIB REQUIRED)  # WABinary: compressed stanzas
# protobuf >= 22 needs abseil symbols at link time; older system protobuf
# (e.g. Ubuntu 24.04's 3.21) has no abseil dependency.
find_package(absl QUIET)

# mbedtls, IXWebSocket, yyjson, monocypher, qrcodegen, stb, googletest (submodules)
add_subdirectory(third_party)

add_library(wa_common src/common.cpp src/json.cpp src/logger.cpp src/crypto/cipher.cpp src/crypto/curve.cpp)
target_include_directories(wa_common PUBLIC src)
target_link_libraries(wa_common PUBLIC mbedcrypto monocypher yyjson)

# WABinary data layer: BinaryNode, token dictionaries, JID helpers
add_library(wa_binary src/binary/constants.cpp src/binary/jid.cpp
  src/binary/encode.cpp src/binary/decode.cpp src/binary/node_utils.cpp)
target_include_directories(wa_binary PUBLIC src)
target_link_libraries(wa_binary PUBLIC wa_common ZLIB::ZLIB)

# WhatsApp protobuf schema -> generated at build time (not committed)
add_library(wa_proto STATIC)
protobuf_generate(TARGET wa_proto PROTOS proto/WAProto.proto
  IMPORT_DIRS proto LANGUAGE cpp)
target_link_libraries(wa_proto PUBLIC protobuf::libprotobuf)
if(absl_FOUND)
  # A shared libprotobuf does not re-export its abseil dependencies, so link
  # the ones our code (generated code, util/json_util's absl::Status) uses.
  foreach(lib log_internal_check_op log_internal_message status statusor strings)
    if(TARGET absl::${lib})
      target_link_libraries(wa_proto PUBLIC absl::${lib})
    endif()
  endforeach()
endif()
# protobuf's own protobuf_generate strips IMPORT_DIRS (-> build/WAProto.pb.h);
# CMake's FindProtobuf version keeps the source subdir (-> build/proto/...).
target_include_directories(wa_proto PUBLIC ${CMAKE_CURRENT_BINARY_DIR}
  ${CMAKE_CURRENT_BINARY_DIR}/proto)

# Noise XX handshake + encrypted transport framing
add_library(wa_noise src/noise/noise_handler.cpp)
target_include_directories(wa_noise PUBLIC src)
target_link_libraries(wa_noise PUBLIC wa_common wa_proto)

# Auth state: creds (Baileys creds.json), key store, auth folder, pre-keys
add_library(wa_auth src/auth/creds_init.cpp src/auth/creds_store.cpp src/auth/keys.cpp
  src/auth/auth_state.cpp src/auth/prekeys.cpp)
target_include_directories(wa_auth PUBLIC src)
target_link_libraries(wa_auth PUBLIC wa_common wa_binary wa_proto)

# Signal protocol (C++ port of libsignal-node + Baileys' sender-key group cipher)
add_library(wa_signal
  src/signal/signal_crypto.cpp src/signal/protocol_address.cpp src/signal/keyhelper.cpp
  src/signal/session_record.cpp src/signal/session_builder.cpp src/signal/session_cipher.cpp
  src/signal/group/sender_key_state.cpp src/signal/group/group_cipher.cpp
  src/signal/lid_mapping.cpp src/signal/repository.cpp)
target_include_directories(wa_signal PUBLIC src)
target_link_libraries(wa_signal PUBLIC wa_common wa_proto wa_binary wa_auth)

# Auth registration/login/QR/pairing
add_library(wa_validate src/auth/validate_connection.cpp)
target_include_directories(wa_validate PUBLIC src)
target_link_libraries(wa_validate PUBLIC wa_auth wa_binary wa_proto qrcodegen)

# Binary WebSocket client + WASocket orchestration
add_library(wa_socket src/socket/ws_client.cpp src/socket/socket.cpp src/socket/version.cpp
  src/socket/usync.cpp src/socket/chats.cpp src/socket/groups.cpp src/socket/messages_send.cpp src/socket/messages_recv.cpp
  src/socket/communities.cpp src/socket/mex.cpp src/socket/newsletter.cpp src/socket/business.cpp)

# Message pipeline utilities (Baileys Utils/*): decode/decrypt, processing,
# retries, tc-tokens, group metadata.
add_library(wa_utils src/types/types.cpp src/utils/generics.cpp src/utils/proto_json.cpp
  src/utils/decode_wa_message.cpp src/utils/process_message.cpp src/utils/message_retry_manager.cpp
  src/utils/group_metadata.cpp src/utils/tc_token.cpp src/utils/messages.cpp src/utils/reporting.cpp
  src/utils/media.cpp src/utils/http.cpp src/utils/chat_utils.cpp src/utils/history.cpp
  src/utils/business.cpp src/utils/image.cpp src/utils/audio.cpp src/utils/link_preview.cpp src/utils/event_buffer.cpp src/wam/encode.cpp src/wam/constants.cpp)
target_include_directories(wa_utils PUBLIC src)
target_link_libraries(wa_utils PUBLIC wa_common wa_binary wa_proto wa_auth wa_signal ixwebsocket
  PRIVATE stb)
if(BAILEYS_WITH_OPUS)
  target_link_libraries(wa_utils PRIVATE opus)
  target_compile_definitions(wa_utils PRIVATE BAILEYS_HAS_OPUS=1)
endif()

target_include_directories(wa_socket PUBLIC src)
target_link_libraries(wa_socket PUBLIC wa_common wa_binary wa_noise wa_validate wa_signal wa_utils
  ixwebsocket qrcodegen)

# Example app: QR pairing + relogin
add_executable(baileys_cpp src/main.cpp)
target_link_libraries(baileys_cpp PRIVATE wa_socket qrcodegen)

if(BAILEYS_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
