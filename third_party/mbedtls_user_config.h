/* Additions to mbedTLS's default configuration (MBEDTLS_USER_CONFIG_FILE,
 * set for every target by the top-level CMakeLists.txt).
 *
 * THREADING: the WebSocket I/O thread and HTTP requests on other threads run
 * TLS sessions at the same time; TLS 1.3 goes through PSA crypto's global key
 * store, which mbedTLS only guards with MBEDTLS_THREADING_C. */
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_PTHREAD

/* Self-tests are never run here; their operation counters in ecp.c are
 * unsynchronized globals. */
#undef MBEDTLS_SELF_TEST

/* SHA-256 on the ARMv8 Crypto Extensions where the CPU has them (Raspberry
 * Pi 5, most phones/SBCs, Apple silicon), detected at run time; ignored on
 * other architectures. Media hashing and every Signal HMAC use it. */
#define MBEDTLS_SHA256_USE_ARMV8_A_CRYPTO_IF_PRESENT
