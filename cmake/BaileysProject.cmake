# The one include of baileys-cpp's build (the top-level CMakeLists.txt), in this order:
#   BaileysConfig      every option, its default per platform, and the checks of how they combine
#   BaileysTags        BAILEYS_TAGS from what is configured, baileys_has(), baileys_summary()
#   BaileysInstrument  sanitizers, hardening, fuzzing coverage, the test timeout scale
#   BaileysTargets     baileys_target(), baileys_test(), baileys_add_fuzz_target(), ...
# Presets for the usual configurations: CMakePresets.json (`cmake --list-presets`).
include_guard(GLOBAL)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)  # for editor/clangd IntelliSense

include(BaileysConfig)
include(BaileysTags)
include(BaileysInstrument)
include(BaileysTargets)
