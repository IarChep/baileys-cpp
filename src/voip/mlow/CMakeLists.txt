# MLow: bit-exact with whatsapp-rust, so floating point must evaluate as Rust does.
# Rust never fuses multiply-add; neither may we. Never -ffast-math or -Ofast here.
set(_baileys_mlow_src math.cpp)
list(TRANSFORM _baileys_mlow_src PREPEND ${CMAKE_CURRENT_SOURCE_DIR}/)
add_library(baileys_mlow STATIC ${_baileys_mlow_src})
target_include_directories(baileys_mlow PUBLIC $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src>)
set_target_properties(baileys_mlow PROPERTIES POSITION_INDEPENDENT_CODE ON)
if(MSVC)
  target_compile_options(baileys_mlow PRIVATE /fp:precise)
else()
  target_compile_options(baileys_mlow PRIVATE -ffp-contract=off)
  if(CMAKE_SIZEOF_VOID_P EQUAL 4 AND CMAKE_SYSTEM_PROCESSOR MATCHES "i.86|x86|AMD64")
    target_compile_options(baileys_mlow PRIVATE -msse2 -mfpmath=sse)  # no x87 excess precision
  endif()
endif()
baileys_set_warnings(baileys_mlow)
