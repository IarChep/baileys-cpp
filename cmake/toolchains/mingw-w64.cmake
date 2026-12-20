# cmake/toolchains/mingw-w64.cmake: Windows (NT), x86_64, with MinGW-w64 (the mingw preset).
# Cross from Linux the target's libraries come from a sysroot, never from this machine's /usr; it
# needs a MinGW libprotobuf (+ abseil for protobuf >= 22) and zlib. On Windows (MSYS2) the same file
# builds natively against MSYS2's packages.
#
#   BAILEYS_SYSROOT   the sysroot (cache or environment); default /usr/x86_64-w64-mingw32
#
# Tests run under wine when it is installed. Static runtime: they run without the MinGW DLLs.
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc)
set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++)
set(CMAKE_RC_COMPILER x86_64-w64-mingw32-windres)
set(CMAKE_EXE_LINKER_FLAGS_INIT "-static")

if(NOT CMAKE_HOST_WIN32)
  if(NOT BAILEYS_SYSROOT)
    if(DEFINED ENV{BAILEYS_SYSROOT})
      set(BAILEYS_SYSROOT "$ENV{BAILEYS_SYSROOT}")
    else()
      set(BAILEYS_SYSROOT /usr/x86_64-w64-mingw32)
    endif()
  endif()
  set(BAILEYS_SYSROOT "${BAILEYS_SYSROOT}" CACHE PATH "Sysroot with the target's libraries")
  list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES BAILEYS_SYSROOT)
  set(CMAKE_FIND_ROOT_PATH ${BAILEYS_SYSROOT})
  set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
  set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
  set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
  set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
  find_program(_baileys_wine NAMES wine64 wine)
  if(_baileys_wine)
    set(CMAKE_CROSSCOMPILING_EMULATOR ${_baileys_wine})
  endif()
endif()
