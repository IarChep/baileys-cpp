#include <gtest/gtest.h>

// Proves libsignal FFI links and a basic call succeeds.
//
// NOTE: libsignal's generated signal_ffi.h is cbindgen `language = "C"` output.
// It uses the `enum X {...}; typedef uint8_t X;` idiom (valid C, but a
// conflicting-declaration error in C++, since C++ puts the enum tag in the
// ordinary namespace). So we cannot `#include "signal_ffi.h"` from C++.
// For this linkage smoke test we declare only the 3 symbols we exercise.
// Later tasks that need the full API should generate a C++-safe header
// (cbindgen language = "C++") or wrap the C header behind a C shim TU.
//
// v0.97.4 API (unchanged from v0.75.0): generate takes a pointer to the
// SignalMutPointerPrivateKey wrapper struct (holds `raw`); destroy takes that
// wrapper by value.
extern "C" {
typedef struct SignalPrivateKey SignalPrivateKey;
typedef struct SignalFfiError SignalFfiError;
typedef struct {
  SignalPrivateKey* raw;
} SignalMutPointerPrivateKey;

SignalFfiError* signal_privatekey_generate(SignalMutPointerPrivateKey* out);
SignalFfiError* signal_privatekey_destroy(SignalMutPointerPrivateKey p);
}

TEST(Linkage, GeneratePrivateKey) {
  SignalMutPointerPrivateKey pk = {nullptr};
  SignalFfiError* err = signal_privatekey_generate(&pk);
  ASSERT_EQ(err, nullptr);
  ASSERT_NE(pk.raw, nullptr);
  signal_privatekey_destroy(pk);
}
