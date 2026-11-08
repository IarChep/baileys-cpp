# MLow: bit-exact with whatsapp-rust, so floating point must evaluate as Rust does.
# Rust never fuses multiply-add; neither may we. Never -ffast-math or -Ofast here.
function(baileys_mlow_strict_fp target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /fp:precise)
  else()
    target_compile_options(${target} PRIVATE -ffp-contract=off)
    if(CMAKE_SIZEOF_VOID_P EQUAL 4 AND CMAKE_SYSTEM_PROCESSOR MATCHES "i.86|x86|AMD64")
      target_compile_options(${target} PRIVATE -msse2 -mfpmath=sse)  # no x87 excess precision
    endif()
  endif()
  target_include_directories(${target} PUBLIC $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src>)
  baileys_set_warnings(${target})
endfunction()

# Build tool: seed ROMs -> tables.inc. It runs the same math code, so the tables
# match whatever the codec computes with: strict FP and MLow's own cos, the same
# bits on every target. It runs on the build machine, so a cross build whose
# target cannot run there (a phone) hands over a host build of it instead:
# BAILEYS_MLOW_GEN_TABLES, the mlow_gen_tables of a native build of this tree
# (or of tables/gen_tables.cpp, math.cpp and range_coder.cpp with strict FP).
set(BAILEYS_MLOW_GEN_TABLES "" CACHE FILEPATH "A host-built mlow_gen_tables (cross builds)")
set(_mlow_dir ${CMAKE_CURRENT_SOURCE_DIR})
if(BAILEYS_MLOW_GEN_TABLES)
  set(_mlow_gen ${BAILEYS_MLOW_GEN_TABLES})
  set(_mlow_gen_dep ${BAILEYS_MLOW_GEN_TABLES})
else()
  add_executable(mlow_gen_tables tables/gen_tables.cpp math.cpp range_coder.cpp)
  baileys_mlow_strict_fp(mlow_gen_tables)
  target_link_libraries(mlow_gen_tables PRIVATE ZLIB::ZLIB)
  # The target file, not the bare target name: CMake substitutes a target name
  # in COMMAND only when not cross-compiling (or with an emulator).
  set(_mlow_gen $<TARGET_FILE:mlow_gen_tables>)
  set(_mlow_gen_dep mlow_gen_tables)
endif()
set(_mlow_seeds ${_mlow_dir}/tables/lsf_seed.bin ${_mlow_dir}/tables/pitch_seed.bin ${_mlow_dir}/tables/cc_seed.bin)
set(_mlow_inc ${CMAKE_CURRENT_BINARY_DIR}/tables.inc)
add_custom_command(OUTPUT ${_mlow_inc}
  COMMAND ${_mlow_gen} ${_mlow_seeds} ${_mlow_inc}
  DEPENDS ${_mlow_gen_dep} ${_mlow_seeds}
  COMMENT "Expanding the MLow seed ROMs")

set(_baileys_mlow_src math.cpp range_coder.cpp tables.cpp packet.cpp params_codec.cpp
  synthesis.cpp postfilter.cpp excitation.cpp decoder.cpp analysis_perc.cpp analysis_lpc.cpp analysis_vad.cpp
  analysis_pitch.cpp lsf_quant.cpp celp_search.cpp encoder.cpp)
list(TRANSFORM _baileys_mlow_src PREPEND ${_mlow_dir}/)
add_library(baileys_mlow STATIC ${_baileys_mlow_src} ${_mlow_inc})
target_include_directories(baileys_mlow PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
set_target_properties(baileys_mlow PROPERTIES POSITION_INDEPENDENT_CODE ON)
baileys_mlow_strict_fp(baileys_mlow)
baileys_integer_sanitize_sources(${_mlow_dir}/range_coder.cpp ${_mlow_dir}/tables.cpp ${_mlow_dir}/packet.cpp
  ${_mlow_dir}/params_codec.cpp ${_mlow_dir}/excitation.cpp ${_mlow_dir}/decoder.cpp ${_mlow_dir}/analysis_lpc.cpp
  ${_mlow_dir}/analysis_vad.cpp ${_mlow_dir}/encoder.cpp)
