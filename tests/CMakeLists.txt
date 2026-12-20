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


# Every test: baileys_test() (cmake/BaileysTargets.cmake) - executable test_<name> from
# test_<name>.cpp, linked with baileys-cpp and gtest_main, warnings on, ctest name <name>.
baileys_test(sockets)
baileys_test(files)
baileys_test(curve)
baileys_test(proto)
baileys_test(cipher)
baileys_test(jid)
baileys_test(binary LIBS ZLIB::ZLIB)
baileys_test(noise)
baileys_test(creds)
baileys_test(validate EXECUTABLE test_validate_connection)

# Offline end-to-end: fake WA server (server-side Noise XX + test cert root)
# drives connect -> QR -> pair-success -> 515 -> relogin -> success.
baileys_test(e2e LIBS ixwebsocket mbedtls mbedx509 mbedcrypto ZLIB::ZLIB TIMEOUT 120)  # fake server, test proxies

# Signal port: byte-exact vectors from libsignal-node / Baileys (tests/interop)
# plus C++<->C++ sessions and groups.
baileys_test(signal INTEROP)
if(NOT WIN32)  # needs fork() and node: POSIX hosts only
  # Live interop against the JS reference stack (skips without node + npm ci).
  baileys_test(signal_interop INTEROP TIMEOUT 120)
endif()

# Auth state: Baileys-compatible auth folder, key store, transactions, pre-keys.
baileys_test(auth_state INTEROP)
# USync, LID mapping, Signal repository (jid-level API, Baileys addressing).
baileys_test(repository INTEROP)
# Message pipeline (decode/decrypt, acks, processMessage, retries) vs Baileys vectors.
baileys_test(messages INTEROP)
# Media keys, encryption, ranged decryption, media retry vs Baileys vectors; stb decodes thumbnails.
if(BAILEYS_WITH_OPUS)  # encodes a test voice note
  baileys_test(media INTEROP LIBS stb opus DEFINES BAILEYS_HAS_OPUS=1)
else()
  baileys_test(media INTEROP LIBS stb)
endif()
# App-state sync (LTHash, patches, snapshots, chat modifications, sync actions) and history
# processing vs Baileys vectors.
baileys_test(appstate INTEROP)
# Networking: HTTP/WebSocket clients, TLS verification, HTTP CONNECT / SOCKS proxies, against
# local servers (IXWebSocket's WebSocket server + test ones).
baileys_test(net LIBS ixwebsocket mbedtls mbedx509 mbedcrypto ZLIB::ZLIB TIMEOUT 120)

add_subdirectory(voip/mlow)

# VoIP: key schedule, RTP/RTCP, STUN, call stanzas (src/voip), against the meowcaller /
# whatsapp-rust vectors in voip/vectors.
foreach(_t keys rtp rtcp stun h264)
  baileys_test(voip_${_t} SOURCES voip/test_voip_${_t}.cpp VECTORS INTEGER_SANITIZE)
endforeach()
baileys_test(voip_stanza SOURCES voip/test_voip_stanza.cpp INTEGER_SANITIZE)
if(BAILEYS_WITH_OPUS)
  baileys_test(voip_codec SOURCES voip/test_voip_codec.cpp INTEGER_SANITIZE DEFINES BAILEYS_HAS_OPUS=1)
else()
  baileys_test(voip_codec SOURCES voip/test_voip_codec.cpp INTEGER_SANITIZE)
endif()
baileys_test(voip_relay SOURCES voip/test_voip_relay.cpp)  # socket_compat.h
baileys_test(voip_call SOURCES voip/test_voip_call.cpp LIBS ixwebsocket TIMEOUT 120)  # fake server
baileys_test(voip_media SOURCES voip/test_voip_media.cpp TIMEOUT 300)

# ------------------------------------------------------- runtime safety
baileys_test(wrapping INTEGER_SANITIZE)

# Sanitizer canaries (cmake/BaileysInstrument.cmake): each mode must catch its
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
