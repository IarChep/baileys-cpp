# Fuzz targets: one tests/fuzz/fuzz_<name>.cpp each (LLVMFuzzerTestOneInput).
# Always built as fuzz_replay_<name> (any compiler) and run by ctest over
# corpus/<name>/ and regressions/<name>/; with BAILEYS_FUZZ=ON (Clang) also as
# the libFuzzer binary fuzz_<name>. See README.md here.

# The planted-bug canary proves the replay runner runs regression files: its
# ctest passes only when the replay crashes on regressions/canary/crash-planted.
baileys_add_fuzz_target(canary SOURCES fuzz_canary.cpp EXPECT_CRASH crash-planted)

# SCTP (src/sctp): see tests/fuzz/targets.txt for the sources each one owns.
baileys_add_fuzz_target(sctp_packet SOURCES fuzz_sctp_packet.cpp LIBS baileys_sctp)
baileys_add_fuzz_target(sctp_assoc SOURCES fuzz_sctp_assoc.cpp LIBS baileys_sctp)
baileys_add_fuzz_target(sctp_pair SOURCES fuzz_sctp_pair.cpp LIBS baileys_sctp)
baileys_add_fuzz_target(dcep SOURCES fuzz_dcep.cpp LIBS baileys_sctp)
baileys_add_fuzz_target(mlow_range SOURCES fuzz_mlow_range.cpp LIBS baileys_mlow)
baileys_add_fuzz_target(mlow_decode SOURCES fuzz_mlow_decode.cpp LIBS baileys_mlow)
baileys_add_fuzz_target(mlow_encode SOURCES fuzz_mlow_encode.cpp LIBS baileys_mlow)
baileys_add_fuzz_target(voip_codec SOURCES fuzz_voip_codec.cpp LIBS baileys-cpp)
baileys_add_fuzz_target(call_engine SOURCES fuzz_call_engine.cpp LIBS baileys-cpp)
baileys_add_fuzz_target(rtp_unprotect SOURCES fuzz_rtp_unprotect.cpp LIBS baileys-cpp)
baileys_add_fuzz_target(rtcp SOURCES fuzz_rtcp.cpp LIBS baileys-cpp)
baileys_add_fuzz_target(stun SOURCES fuzz_stun.cpp LIBS baileys-cpp)
baileys_add_fuzz_target(call_stanza SOURCES fuzz_call_stanza.cpp LIBS baileys-cpp)
baileys_add_fuzz_target(h264 SOURCES fuzz_h264.cpp LIBS baileys-cpp)

baileys_sanitizer_test_env()
