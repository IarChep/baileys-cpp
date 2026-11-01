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

/* MemorySanitizer cannot see through inline assembly (bignum asm, AES-NI,
 * AESCE), and check_config.h rejects MBEDTLS_HAVE_ASM under it: the portable
 * C implementations are used in MSan builds only (cmake/Sanitizers.cmake). */
#if defined(__has_feature)
#if __has_feature(memory_sanitizer)
#undef MBEDTLS_HAVE_ASM
#undef MBEDTLS_AESNI_C
#undef MBEDTLS_AESCE_C
#undef MBEDTLS_PADLOCK_C
#endif
#endif
