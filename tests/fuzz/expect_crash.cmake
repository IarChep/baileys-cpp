# Runs CMD with ARGS (;-separated) and succeeds only if it fails - exit code or
# signal - after replaying EXPECT (a file name it must print).
execute_process(COMMAND ${CMD} ${ARGS} RESULT_VARIABLE _rc OUTPUT_VARIABLE _out ERROR_VARIABLE _err)
if(_rc STREQUAL "0")
  message(FATAL_ERROR "expected ${CMD} to crash, it exited 0:\n${_err}")
endif()
if(NOT _err MATCHES "${EXPECT}")
  message(FATAL_ERROR "${CMD} failed (${_rc}) before replaying ${EXPECT}:\n${_err}")
endif()
message(STATUS "crashed as expected (${_rc}) on ${EXPECT}")
