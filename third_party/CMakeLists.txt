# Third-party dependencies. Every one is a git submodule pinned in .gitmodules:
#   git submodule update --init --recursive --depth 1
#
#   mbedtls      Mbed-TLS/mbedtls 3.6.7 (LTS)   crypto primitives, CSPRNG, TLS
#   IXWebSocket  machinezone/IXWebSocket 11.4.5 tests only: WebSocket/HTTP servers of the fake WA server
#   yyjson       ibireme/yyjson 0.13.0          JSON (creds.json, Signal records)
#   monocypher   LoupVaillant/Monocypher 4.0.3  Curve25519 arithmetic (X25519/XEdDSA)
#   qrcodegen    nayuki/QR-Code-generator       terminal QR rendering
#   stb          nothings/stb                   image decode/resize/JPEG (thumbnails)
#   opus         xiph/opus 1.5.2                voice-note waveforms (optional: BAILEYS_WITH_OPUS)
#   googletest   google/googletest 1.15.2       tests only (BAILEYS_BUILD_TESTS)
#
# Protobuf and zlib come from the system (see the top-level CMakeLists.txt).

# One file that must exist in each checked-out submodule.
set(_markers
  mbedtls/CMakeLists.txt
  mbedtls/framework/CMakeLists.txt   # nested submodule, hence --recursive
  yyjson/CMakeLists.txt
  monocypher/src/monocypher.c
  qrcodegen/cpp/qrcodegen.cpp
  stb/stb_image.h)
if(BAILEYS_BUILD_TESTS)
  list(APPEND _markers googletest/CMakeLists.txt IXWebSocket/CMakeLists.txt)
endif()
foreach(_marker IN LISTS _markers)
  if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${_marker}")
    message(FATAL_ERROR "third_party/${_marker} is missing. Fetch the submodules with:\n"
                        "  git submodule update --init --recursive --depth 1")
  endif()
endforeach()

# --- mbedTLS: library only, no self-tests/programs/install.
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
set(LINK_WITH_PTHREAD ON CACHE BOOL "" FORCE)  # MBEDTLS_THREADING_PTHREAD (mbedtls_user_config.h)
add_subdirectory(mbedtls EXCLUDE_FROM_ALL)

# --- IXWebSocket (tests only: the fake WA server's WebSocket/HTTP servers),
# TLS through the in-tree mbedTLS targets. Its FindMbedTLS only searches the
# system; MBEDTLS_FOUND makes it use these.
if(BAILEYS_BUILD_TESTS)
set(USE_TLS ON CACHE BOOL "" FORCE)
set(USE_MBED_TLS ON CACHE BOOL "" FORCE)
set(IXWEBSOCKET_INSTALL OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FOUND TRUE)
set(MBEDTLS_INCLUDE_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/mbedtls/include)
set(MBEDTLS_LIBRARIES mbedtls mbedx509 mbedcrypto)
add_subdirectory(IXWebSocket EXCLUDE_FROM_ALL)
target_compile_definitions(ixwebsocket PRIVATE IXWEBSOCKET_USE_MBED_TLS_MIN_VERSION_3)
endif()

# --- yyjson
set(YYJSON_INSTALL OFF CACHE BOOL "" FORCE)
add_subdirectory(yyjson EXCLUDE_FROM_ALL)

# --- Monocypher (no CMake of its own): the core file only.
add_library(monocypher STATIC monocypher/src/monocypher.c)
target_include_directories(monocypher PUBLIC monocypher/src)
set_target_properties(monocypher PROPERTIES POSITION_INDEPENDENT_CODE ON)

# --- stb (header-only): one implementation unit, warnings kept out of our code.
add_library(stb STATIC stb_impl.c)
target_include_directories(stb SYSTEM PUBLIC stb)
set_target_properties(stb PROPERTIES POSITION_INDEPENDENT_CODE ON)
# stb_image_write's JPEG bit writer keeps its bit buffer in an int and shifts
# the consumed bits out the top (`bitBuf <<= 8`), which UBSan's shift-base
# check reports; only the low 24 bits are ever used. Not our code (submodule):
# that one check is off for this unit only.
if(BAILEYS_SANITIZE STREQUAL "address,undefined")
  target_compile_options(stb PRIVATE -fno-sanitize=shift-base)
endif()

# --- opus: decoder for voice-note waveforms (Ogg/Opus). Optional.
if(BAILEYS_WITH_OPUS)
  if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/opus/CMakeLists.txt")
    message(FATAL_ERROR "third_party/opus is missing: fetch the submodules, or configure with -DBAILEYS_WITH_OPUS=OFF")
  endif()
  set(OPUS_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
  set(OPUS_BUILD_TESTING OFF CACHE BOOL "" FORCE)
  set(OPUS_BUILD_SHARED_LIBRARY OFF CACHE BOOL "" FORCE)
  set(OPUS_INSTALL_PKG_CONFIG_MODULE OFF CACHE BOOL "" FORCE)
  set(OPUS_INSTALL_CMAKE_CONFIG_MODULE OFF CACHE BOOL "" FORCE)
  # Windows on ARM: opus has no run-time CPU detection for MinGW on ARM
  # (armcpu.c: "no CPU detection method"), and its CMake cannot presume NEON
  # without it (the NEON prototypes need OPUS_ARM_MAY_HAVE_NEON_INTR). Plain C:
  # opus only decodes voice notes for their waveform here.
  if(WIN32 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^arm")
    set(OPUS_DISABLE_INTRINSICS ON CACHE BOOL "" FORCE)
  endif()
  set(CMAKE_POSITION_INDEPENDENT_CODE ON)
  add_subdirectory(opus EXCLUDE_FROM_ALL)
endif()

# --- qrcodegen (no CMake of its own): the C++ edition.
add_library(qrcodegen STATIC qrcodegen/cpp/qrcodegen.cpp)
target_include_directories(qrcodegen PUBLIC qrcodegen/cpp)

# --- googletest
if(BAILEYS_BUILD_TESTS)
  set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
  set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
  add_subdirectory(googletest EXCLUDE_FROM_ALL)
endif()

# Our targets build with strict warnings (BAILEYS_WARNINGS); third-party
# headers are system headers to them, so their macros and inline code do
# not trigger those warnings.
foreach(_dep mbedtls mbedx509 mbedcrypto yyjson monocypher qrcodegen opus ixwebsocket)
  if(TARGET ${_dep})
    get_target_property(_dirs ${_dep} INTERFACE_INCLUDE_DIRECTORIES)
    if(_dirs)
      set_target_properties(${_dep} PROPERTIES INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "${_dirs}")
    endif()
  endif()
endforeach()
