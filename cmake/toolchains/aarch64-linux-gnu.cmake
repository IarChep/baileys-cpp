# cmake/toolchains/aarch64-linux-gnu.cmake: Linux on 64-bit ARM, with the GNU cross compiler
# (the aarch64 preset). Everything the target links comes from a sysroot, never from this
# machine's /usr: a build that found the host's libz.so and protobuf headers produced ARM objects
# that could not link. The sysroot needs the target's libprotobuf (+ abseil for protobuf >= 22)
# and zlib; the rest is built from third_party/.
#
#   BAILEYS_SYSROOT   the sysroot (cache or environment); default /usr/aarch64-linux-gnu
#
# protoc runs on this machine (host program); its version must match the sysroot's libprotobuf.
# Tests run under qemu-aarch64 when it is installed; otherwise they are built only.
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)
set(CMAKE_C_COMPILER aarch64-linux-gnu-gcc)
set(CMAKE_CXX_COMPILER aarch64-linux-gnu-g++)

if(NOT BAILEYS_SYSROOT)
  if(DEFINED ENV{BAILEYS_SYSROOT})
    set(BAILEYS_SYSROOT "$ENV{BAILEYS_SYSROOT}")
  else()
    set(BAILEYS_SYSROOT /usr/aarch64-linux-gnu)
  endif()
endif()
set(BAILEYS_SYSROOT "${BAILEYS_SYSROOT}" CACHE PATH "Sysroot with the target's libraries")
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES BAILEYS_SYSROOT)

set(CMAKE_FIND_ROOT_PATH ${BAILEYS_SYSROOT})
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)  # protoc and other build tools: this machine's
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

find_program(_baileys_qemu NAMES qemu-aarch64 qemu-aarch64-static)
if(_baileys_qemu)
  set(CMAKE_CROSSCOMPILING_EMULATOR ${_baileys_qemu} -L ${BAILEYS_SYSROOT})
endif()
