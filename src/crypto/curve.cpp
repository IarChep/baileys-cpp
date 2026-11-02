#include "crypto/curve.h"

#include <monocypher.h>

#include <algorithm>
#include <array>
#include <mutex>
#include <stdexcept>
#include <unordered_map>

#include "crypto/cipher.h"

#ifdef BAILEYS_HAS_SODIUM
#include <sodium.h>
#endif

// Monocypher supplies constant-time Curve25519/Ed25519 field and group
// arithmetic; the Signal-specific constructions (key format, XEdDSA) are here.
// With BAILEYS_WITH_SODIUM the scalar multiplications and the signature
// check go to libsodium instead (2.5-4x faster on 64-bit CPUs); the results
// are the same bytes.
namespace wa::crypto {
namespace {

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

// Montgomery u -> Edwards y (sign bit clear). An inversion, so the last few
// hundred conversions are kept: a group's sender key signs every message.
// Public data only.
void toEdwards(uint8_t A[32], const uint8_t u[32]) {
  using Key = std::array<uint8_t, 32>;
  struct Hash {
    size_t operator()(const Key& k) const noexcept {
      size_t h;
      std::copy_n(k.data(), sizeof h, reinterpret_cast<uint8_t*>(&h));
      return h;
    }
  };
  static std::mutex mtx;
  static std::unordered_map<Key, Key, Hash> cache;
  Key uk;
  std::copy_n(u, 32, uk.begin());
  {
    std::lock_guard<std::mutex> lk(mtx);
    if (auto it = cache.find(uk); it != cache.end()) {
      std::copy(it->second.begin(), it->second.end(), A);
      return;
    }
  }
  crypto_x25519_to_eddsa(A, u);
  std::lock_guard<std::mutex> lk(mtx);
  if (cache.size() >= 512) cache.clear();
  Key ak;
  std::copy_n(A, 32, ak.begin());
  cache.emplace(uk, ak);
}

#ifdef BAILEYS_HAS_SODIUM
void sodium() {
  static const bool ok = sodium_init() >= 0;
  if (!ok) throw std::runtime_error("libsodium failed to initialize");
}
#endif

}  // namespace

const char* curveBackend() noexcept {
#ifdef BAILEYS_HAS_SODIUM
  return "libsodium";
#else
  return "monocypher";
#endif
}

Bytes signalPubKey(const Bytes& pub32) {
  if (pub32.size() == 33 && pub32[0] == 0x05) return pub32;
  Bytes out{0x05};
  out.insert(out.end(), pub32.begin(), pub32.end());
  return out;
}

Result<Bytes> rawPubKey(const Bytes& pub) {
  if (pub.size() == 33 && pub[0] == 0x05) return Bytes(pub.begin() + 1, pub.end());
  if (pub.size() == 32) return pub;
  return fail("Invalid public key", 400, "crypto");
}

// [k]9 on the Montgomery curve. Monocypher: [k]B on Edwards (fixed-base
// comb) mapped to Montgomery u, the same point about twice as fast as its
// ladder.
KeyPair keyPairFromPrivate(const Bytes& priv) {
  Secret k;
  loadPriv(k, priv);
  Bytes pub(32);
#ifdef BAILEYS_HAS_SODIUM
  sodium();
  if (crypto_scalarmult_curve25519_base(pub.data(), k.b) != 0) throw std::runtime_error("Invalid private key");
#else
  uint8_t A[32];
  crypto_eddsa_scalarbase(A, k.b);
  crypto_eddsa_to_x25519(pub.data(), A);
#endif
  return KeyPair{Bytes(k.b, k.b + 32), pub};
}

KeyPair generateKeyPair() {
  Bytes seed = randomBytes(32);
  KeyPair kp = keyPairFromPrivate(seed);
  crypto_wipe(seed.data(), seed.size());
  return kp;
}

Result<Bytes> sharedKey(const Bytes& priv, const Bytes& pub) {
  WA_TRY(theirs, rawPubKey(pub));
  Secret k;
  loadPriv(k, priv);
  Bytes out(32);
#ifdef BAILEYS_HAS_SODIUM
  sodium();
  // fails exactly on an all-zero result
  const bool zero = crypto_scalarmult_curve25519(out.data(), k.b, theirs.data()) != 0;
#else
  crypto_x25519(out.data(), k.b, theirs.data());
  uint8_t acc = 0;
  for (uint8_t b : out) acc |= b;
  const bool zero = acc == 0;
#endif
  // All-zero output = low-order peer key; Node's diffieHellman rejects it too.
  if (zero) return fail("Invalid public key (low order point)", 400, "crypto");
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
#ifdef BAILEYS_HAS_SODIUM
  sodium();
  if (crypto_scalarmult_ed25519_base_noclamp(A, a.b) != 0) throw std::runtime_error("Invalid private key");
#else
  crypto_eddsa_scalarbase(A, a.b);
#endif
  const uint8_t signBit = A[31] & 0x80;

  Secret r;
  {
    Bytes in = cat({{a.b, 32}, {msg.data(), msg.size()}});
    reduceHash(r.b, in);
    crypto_wipe(in.data(), in.size());
  }
  Bytes sig(64);
  uint8_t h[32];
#ifdef BAILEYS_HAS_SODIUM
  if (crypto_scalarmult_ed25519_base_noclamp(sig.data(), r.b) != 0) throw std::runtime_error("XEdDSA nonce is zero");
  reduceHash(h, cat({{sig.data(), 32}, {A, 32}, {msg.data(), msg.size()}}));
  Secret aModL, ha;
  {
    uint8_t wide[64] = {};
    std::copy(a.b, a.b + 32, wide);
    crypto_core_ed25519_scalar_reduce(aModL.b, wide);
    crypto_wipe(wide, sizeof wide);
  }
  crypto_core_ed25519_scalar_mul(ha.b, h, aModL.b);
  crypto_core_ed25519_scalar_add(sig.data() + 32, ha.b, r.b);  // s = h*a + r
#else
  crypto_eddsa_scalarbase(sig.data(), r.b);  // R
  reduceHash(h, cat({{sig.data(), 32}, {A, 32}, {msg.data(), msg.size()}}));
  crypto_eddsa_mul_add(sig.data() + 32, h, a.b, r.b);  // s = h*a + r
#endif
  sig[63] |= signBit;  // s < L < 2^253, so bit 255 is free
  return sig;
}

// curve25519_sign_open: convert the Montgomery key to Edwards (y = (u-1)/(u+1))
// with the sign bit taken from the signature, then plain Ed25519 verification.
bool verify(const Bytes& pub, const Bytes& msg, const Bytes& sig) {
  if (sig.size() != 64) return false;
  auto raw = rawPubKey(pub);
  if (!raw) return false;
  Bytes& u = *raw;
  uint8_t A[32];
  toEdwards(A, u.data());
  A[31] |= sig[63] & 0x80;

  uint8_t s[64];
  std::copy(sig.begin(), sig.end(), s);
  s[63] &= 0x7F;

#ifdef BAILEYS_HAS_SODIUM
  sodium();
  return crypto_sign_ed25519_verify_detached(s, msg.data(), msg.size(), A) == 0;
#else
  uint8_t h[32];
  reduceHash(h, cat({{s, 32}, {A, 32}, {msg.data(), msg.size()}}));
  return crypto_eddsa_check_equation(s, A, h) == 0;
#endif
}

}  // namespace wa::crypto
