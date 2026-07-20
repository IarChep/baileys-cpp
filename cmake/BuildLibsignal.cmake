# Builds libsignal-ffi (Rust) and exposes it as imported target `libsignal::ffi`.
#
# libsignal pinned at tag v0.75.0 (see .gitmodules / submodule HEAD).
# signal_ffi.h location for this version:
#   third_party/libsignal/swift/Sources/SignalFfi/signal_ffi.h
# (confirmed via `find third_party/libsignal -name signal_ffi.h`).
set(LIBSIGNAL_DIR ${CMAKE_SOURCE_DIR}/third_party/libsignal)
set(LIBSIGNAL_LIB ${LIBSIGNAL_DIR}/target/release/libsignal_ffi.a)

# libsignal-ffi -> boring/BoringSSL uses bindgen, which needs libclang. bindgen 0.70
# (pinned by v0.75.0) does NOT work with libclang >= 19 (emits opaque structs and the
# build fails). This machine's system libclang is 22, so we force libclang 18 via
# LIBCLANG_PATH. Override -DLIBSIGNAL_LIBCLANG_PATH=... if your libclang 18 lives elsewhere.
if(NOT DEFINED LIBSIGNAL_LIBCLANG_PATH)
  set(LIBSIGNAL_LIBCLANG_PATH "$ENV{HOME}/.local/opt/clang18/usr/lib/llvm18/lib")
endif()

add_custom_command(
  OUTPUT ${LIBSIGNAL_LIB}
  COMMAND ${CMAKE_COMMAND} -E env LIBCLANG_PATH=${LIBSIGNAL_LIBCLANG_PATH}
          cargo build --release -p libsignal-ffi
  WORKING_DIRECTORY ${LIBSIGNAL_DIR}
  COMMENT "Building libsignal-ffi (cargo, release, libclang18) -- first build takes 10-20 min"
  VERBATIM)
add_custom_target(build_libsignal DEPENDS ${LIBSIGNAL_LIB})

add_library(libsignal::ffi STATIC IMPORTED GLOBAL)
add_dependencies(libsignal::ffi build_libsignal)
set_target_properties(libsignal::ffi PROPERTIES
  IMPORTED_LOCATION ${LIBSIGNAL_LIB}
  INTERFACE_INCLUDE_DIRECTORIES "${LIBSIGNAL_DIR}/swift/Sources/SignalFfi")
# libsignal_ffi.a needs pthread/dl/m at link time
set_property(TARGET libsignal::ffi PROPERTY INTERFACE_LINK_LIBRARIES pthread dl m)
