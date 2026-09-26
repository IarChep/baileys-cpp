#include "crypto/curve.h"

#include <monocypher.h>

#include <algorithm>
#include <stdexcept>

#include "crypto/cipher.h"

// Monocypher supplies constant-time Curve25519/Ed25519 field and group
// arithmetic; the Signal-specific constructions (key format, XEdDSA) are here.
namespace wa::crypto {
namespace {

// Wipes a secret buffer when it leaves scope.
// Key material wiped when it goes out of scope; never copied.
struct Secret {
  uint8_t b[32];
  Secret() = default;
  ~Secret() { crypto_wipe(b, sizeof(b)); }
  Secret(const Secret&) = delete;
  Secret& operator=(const Secret&) = delete;
};

void clamp(uint8_t k[32]) {
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
}

void loadPriv(Secret& out, const Bytes& priv) {
  if (priv.size() != 32) throw std::runtime_error("Incorrect private key length");
  std::copy(priv.begin(), priv.end(), out.b);
  // Keys from Node/OpenSSL (Baileys) may be stored unclamped; X25519 and
  // XEdDSA both operate on the clamped scalar.
  clamp(out.b);
}

Bytes cat(std::initializer_list<std::pair<const uint8_t*, size_t>> parts) {
  Bytes out;
  for (auto [p, n] : parts) out.insert(out.end(), p, p + n);
  return out;
}

void reduceHash(uint8_t out[32], const Bytes& input) {
  Bytes h = sha512(input);
  crypto_eddsa_reduce(out, h.data());
  crypto_wipe(h.data(), h.size());
}

}  // namespace

Bytes signalPubKey(const Bytes& pub32) {
  if (pub32.size() == 33 && pub32[0] == 0x05) return pub32;
  Bytes out{0x05};
  out.insert(out.end(), pub32.begin(), pub32.end());
  return out;
}

Bytes rawPubKey(const Bytes& pub) {
  if (pub.size() == 33 && pub[0] == 0x05) return Bytes(pub.begin() + 1, pub.end());
  if (pub.size() == 32) return pub;
  throw std::runtime_error("Invalid public key");
}

KeyPair keyPairFromPrivate(const Bytes& priv) {
  Secret k;
  loadPriv(k, priv);
  Bytes pub(32);
  crypto_x25519_public_key(pub.data(), k.b);
  return KeyPair{Bytes(k.b, k.b + 32), pub};
}

KeyPair generateKeyPair() {
  Bytes seed = randomBytes(32);
  KeyPair kp = keyPairFromPrivate(seed);
  crypto_wipe(seed.data(), seed.size());
  return kp;
}

Bytes sharedKey(const Bytes& priv, const Bytes& pub) {
  Bytes theirs = rawPubKey(pub);
  Secret k;
  loadPriv(k, priv);
  Bytes out(32);
  crypto_x25519(out.data(), k.b, theirs.data());
  // All-zero output = low-order peer key; Node's diffieHellman rejects it too.
  uint8_t acc = 0;
  for (uint8_t b : out) acc |= b;
  if (acc == 0) throw std::runtime_error("Invalid public key (low order point)");
  return out;
}

// curve25519-js curve25519_sign + crypto_sign_direct (no random suffix):
//   a = clamp(k), A = [a]B (its sign bit is carried in sig[63])
//   r = SHA512(a || M) mod L, R = [r]B
//   h = SHA512(R || A || M) mod L, s = r + h*a mod L
Bytes sign(const Bytes& priv, const Bytes& msg) {
  Secret a;
  loadPriv(a, priv);
  uint8_t A[32];
  crypto_eddsa_scalarbase(A, a.b);
  const uint8_t signBit = A[31] & 0x80;

  Secret r;
  {
    Bytes in = cat({{a.b, 32}, {msg.data(), msg.size()}});
    reduceHash(r.b, in);
    crypto_wipe(in.data(), in.size());
  }
  Bytes sig(64);
  crypto_eddsa_scalarbase(sig.data(), r.b);  // R

  uint8_t h[32];
  reduceHash(h, cat({{sig.data(), 32}, {A, 32}, {msg.data(), msg.size()}}));
  crypto_eddsa_mul_add(sig.data() + 32, h, a.b, r.b);  // s = h*a + r
  sig[63] |= signBit;                                  // s < L < 2^253, so bit 255 is free
  return sig;
}

// curve25519_sign_open: convert the Montgomery key to Edwards (y = (u-1)/(u+1))
// with the sign bit taken from the signature, then plain Ed25519 verification.
bool verify(const Bytes& pub, const Bytes& msg, const Bytes& sig) {
  if (sig.size() != 64) return false;
  Bytes u = rawPubKey(pub);
  uint8_t A[32];
  crypto_x25519_to_eddsa(A, u.data());
  A[31] |= sig[63] & 0x80;

  uint8_t s[64];
  std::copy(sig.begin(), sig.end(), s);
  s[63] &= 0x7F;

  uint8_t h[32];
  reduceHash(h, cat({{s, 32}, {A, 32}, {msg.data(), msg.size()}}));
  return crypto_eddsa_check_equation(s, A, h) == 0;
}

}  // namespace wa::crypto
