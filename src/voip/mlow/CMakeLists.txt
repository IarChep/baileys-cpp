include(${CMAKE_CURRENT_SOURCE_DIR}/strict_fp.cmake)  # mlow_strict_fp(): no fused multiply-add
function(baileys_mlow_strict_fp target)
  mlow_strict_fp(${target})
  target_include_directories(${target} PUBLIC $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src>)
endfunction()

# Build tool: seed ROMs -> tables.inc. It runs the same math code, so the tables match whatever the
# codec computes with. It runs on this machine: a cross build uses CMAKE_CROSSCOMPILING_EMULATOR to
# run the target's build of it, or, without one, builds it for this machine (tables/CMakeLists.txt);
# BAILEYS_MLOW_TABLES_GENERATOR takes one built elsewhere.
set(BAILEYS_MLOW_TABLES_GENERATOR "" CACHE FILEPATH "A mlow_gen_tables built for this machine (cross builds); empty: built here")
set(_mlow_dir ${CMAKE_CURRENT_SOURCE_DIR})
set(_mlow_seeds ${_mlow_dir}/tables/lsf_seed.bin ${_mlow_dir}/tables/pitch_seed.bin ${_mlow_dir}/tables/cc_seed.bin)
set(_mlow_inc ${CMAKE_CURRENT_BINARY_DIR}/tables.inc)
if(BAILEYS_MLOW_TABLES_GENERATOR)
  set(_mlow_gen ${BAILEYS_MLOW_TABLES_GENERATOR})
  set(_mlow_gen_dep ${BAILEYS_MLOW_TABLES_GENERATOR})  # a file another step may make: ordered after it
elseif((CMAKE_CROSSCOMPILING AND NOT CMAKE_CROSSCOMPILING_EMULATOR) OR BAILEYS_MLOW_HOST_GENERATOR)
  # (BAILEYS_MLOW_HOST_GENERATOR=ON takes this path in a native build: how it is tested)
  include(ExternalProject)
  set(_host_dir ${CMAKE_CURRENT_BINARY_DIR}/host-tools)
  set(_mlow_gen ${_host_dir}/mlow_gen_tables${CMAKE_HOST_EXECUTABLE_SUFFIX})
  ExternalProject_Add(mlow_gen_tables_host
    SOURCE_DIR ${_mlow_dir}/tables
    BINARY_DIR ${_host_dir}
    CMAKE_ARGS -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=<INSTALL_DIR>
    INSTALL_COMMAND ""
    BUILD_BYPRODUCTS ${_mlow_gen})
  set(_mlow_gen_dep mlow_gen_tables_host)
else()
  add_executable(mlow_gen_tables tables/gen_tables.cpp math.cpp range_coder.cpp)
  baileys_mlow_strict_fp(mlow_gen_tables)
  baileys_target(mlow_gen_tables)
  target_link_libraries(mlow_gen_tables PRIVATE ZLIB::ZLIB)
  set(_mlow_gen mlow_gen_tables)  # a target: the emulator runs it in a cross build
  set(_mlow_gen_dep mlow_gen_tables)
endif()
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
baileys_target(baileys_mlow FUZZ_COVERAGE)
baileys_integer_sanitize_sources(${_mlow_dir}/range_coder.cpp ${_mlow_dir}/tables.cpp ${_mlow_dir}/packet.cpp
  ${_mlow_dir}/params_codec.cpp ${_mlow_dir}/excitation.cpp ${_mlow_dir}/decoder.cpp ${_mlow_dir}/analysis_lpc.cpp
  ${_mlow_dir}/analysis_vad.cpp ${_mlow_dir}/encoder.cpp)
