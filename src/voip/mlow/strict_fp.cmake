# MLow: bit-exact with whatsapp-rust, so floating point must evaluate as Rust does. Rust never fuses
# multiply-add; neither may we. Never -ffast-math or -Ofast here. Shared by the codec's build
# (CMakeLists.txt here) and the host build of its table generator (tables/CMakeLists.txt), so the
# tables match whatever the codec computes with.
function(mlow_strict_fp target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /fp:precise)
  else()
    target_compile_options(${target} PRIVATE -ffp-contract=off)
    if(CMAKE_SIZEOF_VOID_P EQUAL 4 AND CMAKE_SYSTEM_PROCESSOR MATCHES "i.86|x86|AMD64")
      target_compile_options(${target} PRIVATE -msse2 -mfpmath=sse)  # no x87 excess precision
    endif()
  endif()
endfunction()
