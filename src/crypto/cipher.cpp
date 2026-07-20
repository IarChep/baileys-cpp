#include "crypto/cipher.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <stdexcept>

namespace wa::crypto {
namespace {
constexpr int kGcmTagLen = 16;

[[noreturn]] void fail(const char* what) { throw std::runtime_error(what); }
}  // namespace

Bytes randomBytes(size_t n) {
  Bytes out(n);
  if (RAND_bytes(out.data(), static_cast<int>(n)) != 1) fail("RAND_bytes failed");
  return out;
}

static Bytes digest(const EVP_MD* md, const Bytes& data) {
  Bytes out(EVP_MD_get_size(md));
  unsigned int len = 0;
  if (EVP_Digest(data.data(), data.size(), out.data(), &len, md, nullptr) != 1)
    fail("EVP_Digest failed");
  out.resize(len);
  return out;
}

Bytes sha256(const Bytes& data) { return digest(EVP_sha256(), data); }
Bytes md5(const Bytes& data) { return digest(EVP_md5(), data); }

Bytes hmacSha256(const Bytes& key, const Bytes& data) {
  Bytes out(EVP_MD_get_size(EVP_sha256()));
  unsigned int len = 0;
  if (!HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), data.data(),
            data.size(), out.data(), &len))
    fail("HMAC failed");
  out.resize(len);
  return out;
}

Bytes hkdf(const Bytes& ikm, size_t length, const Bytes& salt, const Bytes& info) {
  // RFC 5869 permits a zero-length IKM (Baileys' finishInit uses one), but
  // OpenSSL's set1_hkdf_key rejects a null/zero key. Do extract+expand by hand
  // in that case: PRK = HMAC(salt, ""), then standard expand.
  if (ikm.empty()) {
    Bytes prk = hmacSha256(salt, {});  // salt is the HMAC key; empty IKM message
    Bytes out;
    Bytes t;
    uint8_t counter = 1;
    while (out.size() < length) {
      Bytes input = t;
      input.insert(input.end(), info.begin(), info.end());
      input.push_back(counter++);
      t = hmacSha256(prk, input);
      out.insert(out.end(), t.begin(), t.end());
    }
    out.resize(length);
    return out;
  }
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
  if (!ctx) fail("HKDF ctx alloc failed");
  Bytes out(length);
  size_t outlen = length;
  bool ok = EVP_PKEY_derive_init(ctx) == 1 &&
            EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) == 1 &&
            EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt.data(),
                                        static_cast<int>(salt.size())) == 1 &&
            EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm.data(),
                                       static_cast<int>(ikm.size())) == 1 &&
            EVP_PKEY_CTX_add1_hkdf_info(ctx, info.data(),
                                        static_cast<int>(info.size())) == 1 &&
            EVP_PKEY_derive(ctx, out.data(), &outlen) == 1;
  EVP_PKEY_CTX_free(ctx);
  if (!ok || outlen != length) fail("HKDF derive failed");
  return out;
}

Bytes aesGcmEncrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv,
                    const Bytes& aad) {
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) fail("cipher ctx alloc failed");
  Bytes out(plaintext.size() + kGcmTagLen);
  int len = 0, total = 0;
  bool ok =
      EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                          static_cast<int>(iv.size()), nullptr) == 1 &&
      EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) == 1;
  if (ok && !aad.empty())
    ok = EVP_EncryptUpdate(ctx, nullptr, &len, aad.data(),
                           static_cast<int>(aad.size())) == 1;
  if (ok) {
    ok = EVP_EncryptUpdate(ctx, out.data(), &len, plaintext.data(),
                           static_cast<int>(plaintext.size())) == 1;
    total = len;
  }
  if (ok) {
    ok = EVP_EncryptFinal_ex(ctx, out.data() + total, &len) == 1;
    total += len;
  }
  if (ok)
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, kGcmTagLen,
                             out.data() + total) == 1;
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) fail("AES-GCM encrypt failed");
  out.resize(total + kGcmTagLen);
  return out;
}

Bytes aesGcmDecrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv,
                    const Bytes& aad) {
  if (ciphertext.size() < static_cast<size_t>(kGcmTagLen))
    fail("ciphertext too short for GCM tag");
  const size_t ctLen = ciphertext.size() - kGcmTagLen;
  const uint8_t* tag = ciphertext.data() + ctLen;

  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) fail("cipher ctx alloc failed");
  Bytes out(ctLen);
  int len = 0, total = 0;
  bool ok =
      EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                          static_cast<int>(iv.size()), nullptr) == 1 &&
      EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) == 1;
  if (ok && !aad.empty())
    ok = EVP_DecryptUpdate(ctx, nullptr, &len, aad.data(),
                           static_cast<int>(aad.size())) == 1;
  if (ok) {
    ok = EVP_DecryptUpdate(ctx, out.data(), &len, ciphertext.data(),
                           static_cast<int>(ctLen)) == 1;
    total = len;
  }
  if (ok)
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, kGcmTagLen,
                             const_cast<uint8_t*>(tag)) == 1;
  if (ok) ok = EVP_DecryptFinal_ex(ctx, out.data() + total, &len) == 1;
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) fail("AES-GCM decrypt: authentication tag mismatch");
  out.resize(total + len);
  return out;
}

}  // namespace wa::crypto
