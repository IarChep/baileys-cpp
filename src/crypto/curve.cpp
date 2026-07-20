#include "crypto/curve.h"

#include <cstdint>
#include <memory>
#include <stdexcept>

// libsignal's signal_ffi.h is cbindgen `language = "C"` output and does not
// compile as C++ (enum-tag / typedef name clashes). So we extern-C-declare the
// exact FFI functions and wrapper structs we use here, copied verbatim from
// third_party/libsignal/swift/Sources/SignalFfi/signal_ffi.h (v0.97.4).
extern "C" {
typedef struct SignalPrivateKey SignalPrivateKey;
typedef struct SignalPublicKey SignalPublicKey;
typedef struct SignalFfiError SignalFfiError;
typedef const int8_t* SignalCStringPtr;

typedef struct { SignalPrivateKey* raw; } SignalMutPointerPrivateKey;
typedef struct { const SignalPrivateKey* raw; } SignalConstPointerPrivateKey;
typedef struct { SignalPublicKey* raw; } SignalMutPointerPublicKey;
typedef struct { const SignalPublicKey* raw; } SignalConstPointerPublicKey;

typedef struct { const uint8_t* base; size_t length; } SignalBorrowedBuffer;
typedef struct { uint8_t* base; size_t length; } SignalOwnedBuffer;

void signal_error_free(SignalFfiError* err);
SignalFfiError* signal_error_get_message(SignalCStringPtr* out, const SignalFfiError* err);
void signal_free_string(const char* buf);
void signal_free_buffer(const unsigned char* buffer, size_t buffer_len);

SignalFfiError* signal_privatekey_generate(SignalMutPointerPrivateKey* out);
SignalFfiError* signal_privatekey_destroy(SignalMutPointerPrivateKey p);
SignalFfiError* signal_privatekey_deserialize(SignalMutPointerPrivateKey* out, SignalBorrowedBuffer data);
SignalFfiError* signal_privatekey_serialize(SignalOwnedBuffer* out, SignalConstPointerPrivateKey obj);
SignalFfiError* signal_privatekey_get_public_key(SignalMutPointerPublicKey* out, SignalConstPointerPrivateKey k);
SignalFfiError* signal_privatekey_agree(SignalOwnedBuffer* out, SignalConstPointerPrivateKey private_key, SignalConstPointerPublicKey public_key);
SignalFfiError* signal_privatekey_sign(SignalOwnedBuffer* out, SignalConstPointerPrivateKey key, SignalBorrowedBuffer message);

SignalFfiError* signal_publickey_destroy(SignalMutPointerPublicKey p);
SignalFfiError* signal_publickey_deserialize(SignalMutPointerPublicKey* out, SignalBorrowedBuffer data);
SignalFfiError* signal_publickey_serialize(SignalOwnedBuffer* out, SignalConstPointerPublicKey obj);
SignalFfiError* signal_publickey_verify(bool* out, SignalConstPointerPublicKey key, SignalBorrowedBuffer message, SignalBorrowedBuffer signature);
}  // extern "C"

namespace wa::crypto {
namespace {

// Check an FFI return; on error, extract+free the message and throw.
void check(SignalFfiError* err, const char* what) {
  if (!err) return;
  SignalCStringPtr msg = nullptr;
  std::string text = what;
  if (!signal_error_get_message(&msg, err) && msg) {
    text += ": ";
    text += reinterpret_cast<const char*>(msg);
    signal_free_string(reinterpret_cast<const char*>(msg));
  }
  signal_error_free(err);
  throw std::runtime_error(text);
}

SignalBorrowedBuffer borrow(const Bytes& b) {
  return SignalBorrowedBuffer{b.data(), b.size()};
}

// RAII: free an owned buffer returned by *_serialize / *_agree / *_sign.
struct OwnedBuffer {
  SignalOwnedBuffer buf{nullptr, 0};
  ~OwnedBuffer() { if (buf.base) signal_free_buffer(buf.base, buf.length); }
  Bytes bytes() const { return Bytes(buf.base, buf.base + buf.length); }
};

struct PrivKey {
  SignalMutPointerPrivateKey p{nullptr};
  ~PrivKey() { if (p.raw) signal_privatekey_destroy(p); }
  SignalConstPointerPrivateKey c() const { return {p.raw}; }
};

struct PubKey {
  SignalMutPointerPublicKey p{nullptr};
  ~PubKey() { if (p.raw) signal_publickey_destroy(p); }
  SignalConstPointerPublicKey c() const { return {p.raw}; }
};

PrivKey loadPriv(const Bytes& priv) {
  PrivKey k;
  check(signal_privatekey_deserialize(&k.p, borrow(priv)), "privatekey_deserialize");
  return k;
}

PubKey loadPub(const Bytes& pub32) {
  Bytes prefixed = signalPubKey(pub32);  // 33-byte 0x05|pub form
  PubKey k;
  check(signal_publickey_deserialize(&k.p, borrow(prefixed)), "publickey_deserialize");
  return k;
}

}  // namespace

Bytes signalPubKey(const Bytes& pub32) {
  Bytes out{0x05};
  out.insert(out.end(), pub32.begin(), pub32.end());
  return out;
}

KeyPair generateKeyPair() {
  PrivKey priv;
  check(signal_privatekey_generate(&priv.p), "privatekey_generate");

  OwnedBuffer privBuf;
  check(signal_privatekey_serialize(&privBuf.buf, priv.c()), "privatekey_serialize");

  PubKey pub;
  check(signal_privatekey_get_public_key(&pub.p, priv.c()), "privatekey_get_public_key");

  OwnedBuffer pubBuf;
  check(signal_publickey_serialize(&pubBuf.buf, pub.c()), "publickey_serialize");

  // Public serialization is 33 bytes: 0x05 | pub. Strip the version byte.
  Bytes pub33 = pubBuf.bytes();
  if (pub33.size() != 33) throw std::runtime_error("unexpected public key length");
  return KeyPair{privBuf.bytes(), Bytes(pub33.begin() + 1, pub33.end())};
}

Bytes sharedKey(const Bytes& priv, const Bytes& pub32) {
  PrivKey pk = loadPriv(priv);
  PubKey pubk = loadPub(pub32);
  OwnedBuffer out;
  check(signal_privatekey_agree(&out.buf, pk.c(), pubk.c()), "privatekey_agree");
  return out.bytes();
}

Bytes sign(const Bytes& priv, const Bytes& msg) {
  PrivKey pk = loadPriv(priv);
  OwnedBuffer out;
  check(signal_privatekey_sign(&out.buf, pk.c(), borrow(msg)), "privatekey_sign");
  return out.bytes();
}

bool verify(const Bytes& pub32, const Bytes& msg, const Bytes& sig) {
  PubKey pubk = loadPub(pub32);
  bool ok = false;
  check(signal_publickey_verify(&ok, pubk.c(), borrow(msg), borrow(sig)), "publickey_verify");
  return ok;
}

}  // namespace wa::crypto
