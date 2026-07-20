# Builds libsignal-ffi (Rust) and exposes it as imported target `libsignal::ffi`.
#
# libsignal pinned at tag v0.97.4 (see .gitmodules / submodule HEAD).
# signal_ffi.h location for this version:
#   third_party/libsignal/swift/Sources/SignalFfi/signal_ffi.h
# (confirmed via `find third_party/libsignal -name signal_ffi.h`).
set(LIBSIGNAL_DIR ${CMAKE_SOURCE_DIR}/third_party/libsignal)
set(LIBSIGNAL_LIB ${LIBSIGNAL_DIR}/target/release/libsignal_ffi.a)

# libsignal-ffi -> boring/BoringSSL uses bindgen, which needs libclang. v0.97.4 pins
# bindgen 0.72, which works with modern libclang, so we build with the SYSTEM libclang
# (22 here) and no LIBCLANG_PATH override is needed.
add_custom_command(
  OUTPUT ${LIBSIGNAL_LIB}
  COMMAND cargo build --release -p libsignal-ffi
  WORKING_DIRECTORY ${LIBSIGNAL_DIR}
  COMMENT "Building libsignal-ffi (cargo, release, system libclang) -- first build takes 10-20 min"
  VERBATIM)
add_custom_target(build_libsignal DEPENDS ${LIBSIGNAL_LIB})

add_library(libsignal::ffi STATIC IMPORTED GLOBAL)
add_dependencies(libsignal::ffi build_libsignal)
set_target_properties(libsignal::ffi PROPERTIES
  IMPORTED_LOCATION ${LIBSIGNAL_LIB}
  INTERFACE_INCLUDE_DIRECTORIES "${LIBSIGNAL_DIR}/swift/Sources/SignalFfi")
# libsignal_ffi.a needs pthread/dl/m at link time
set_property(TARGET libsignal::ffi PROPERTY INTERFACE_LINK_LIBRARIES pthread dl m)
