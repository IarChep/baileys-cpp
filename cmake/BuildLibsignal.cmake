# Builds libsignal-ffi (Rust) and exposes it as imported target `libsignal::ffi`.
#
# libsignal pinned at tag v0.97.4 (see .gitmodules / submodule HEAD).
# signal_ffi.h location for this version:
#   third_party/libsignal/swift/Sources/SignalFfi/signal_ffi.h
# (confirmed via `find third_party/libsignal -name signal_ffi.h`).
set(LIBSIGNAL_DIR ${CMAKE_SOURCE_DIR}/third_party/libsignal)
set(LIBSIGNAL_RAW ${LIBSIGNAL_DIR}/target/release/libsignal_ffi.a)
# Localized archive: libsignal statically embeds BoringSSL, whose EVP_*/SHA*/AES*
# symbols collide with the OpenSSL that wa_common uses. In any binary that links
# BOTH curve (libsignal) and cipher (OpenSSL), the linker can satisfy an
# OpenSSL-intended ref (e.g. EVP_sha256) from BoringSSL, feeding a BoringSSL MD
# struct into OpenSSL's EVP_MD_get_size -> 0-size digest buffer -> SIGSEGV.
# Fix: merge libsignal into one relocatable object and localize EVERY defined
# global except a keep-global allow-list (^signal_ FFI entry points, ^__
# compiler-rt/unwind builtins). This is complete-by-construction: no crypto
# symbol can leak because everything that isn't explicitly kept is localized.
# ponytail: residual ceiling -- a collision can only occur if BoringSSL ever
# exports a signal_- or __-prefixed *crypto* symbol (near-impossible), OR a
# libsignal bump adds new non-signal_ FFI entry points -> add them to the
# keep-global grep in cmake/localize_libsignal.sh.
set(LIBSIGNAL_LIB ${CMAKE_BINARY_DIR}/libsignal_ffi_local.a)

# libsignal-ffi -> boring/BoringSSL uses bindgen, which needs libclang. v0.97.4 pins
# bindgen 0.72, which works with modern libclang, so we build with the SYSTEM libclang
# (22 here) and no LIBCLANG_PATH override is needed.
add_custom_command(
  OUTPUT ${LIBSIGNAL_RAW}
  COMMAND cargo build --release -p libsignal-ffi
  WORKING_DIRECTORY ${LIBSIGNAL_DIR}
  COMMENT "Building libsignal-ffi (cargo, release, system libclang) -- first build takes 10-20 min"
  VERBATIM)

add_custom_command(
  OUTPUT ${LIBSIGNAL_LIB}
  COMMAND bash ${CMAKE_SOURCE_DIR}/cmake/localize_libsignal.sh ${LIBSIGNAL_RAW} ${LIBSIGNAL_LIB}
  DEPENDS ${LIBSIGNAL_RAW} ${CMAKE_SOURCE_DIR}/cmake/localize_libsignal.sh
  COMMENT "Localizing libsignal BoringSSL symbols to avoid OpenSSL collision"
  VERBATIM)

add_custom_target(build_libsignal DEPENDS ${LIBSIGNAL_LIB})

add_library(libsignal::ffi STATIC IMPORTED GLOBAL)
add_dependencies(libsignal::ffi build_libsignal)
set_target_properties(libsignal::ffi PROPERTIES
  IMPORTED_LOCATION ${LIBSIGNAL_LIB}
  INTERFACE_INCLUDE_DIRECTORIES "${LIBSIGNAL_DIR}/swift/Sources/SignalFfi")
# libsignal_ffi.a needs pthread/dl/m at link time
set_property(TARGET libsignal::ffi PROPERTY INTERFACE_LINK_LIBRARIES pthread dl m)
