#!/usr/bin/env bash
# Localize BoringSSL crypto symbols in libsignal_ffi.a so they don't collide with
# the host's OpenSSL. See BuildLibsignal.cmake for the why. Args: <raw.a> <out.a>
set -euo pipefail
RAW="$1"
OUT="$2"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

OBJ="$TMP/merged.o"
# Merge all objects into one relocatable object so intra-BoringSSL cross-object
# references survive localization (localizing across separate archive members
# would hide symbols one member still needs from another).
ld -r --whole-archive "$RAW" -o "$OBJ"

# Localize the C crypto globals (BoringSSL / OpenSSL-name space). Keep signal_*
# and Rust FFI symbols global.
nm "$OBJ" | awk '$2=="T" || $2=="D" || $2=="B" {print $3}' \
  | grep -E '^(EVP_|SHA|AES|CRYPTO_|HMAC|MD5|MD4|BCM_|BN_|EC_|ECDSA_|ECDH_|RSA_|X25519|ED25519|CURVE25519|RAND_|BIO_|ASN1_|OBJ_|OPENSSL_|ERR_|X509|PKCS|CBS_|CBB_|GENERAL|DH_|DSA_|POLY1305|CHACHA|SIPHASH|bn_|ec_|gcm_|aes_|sha|OSSL)' \
  | sort -u > "$TMP/localize.txt"

objcopy --localize-symbols="$TMP/localize.txt" "$OBJ"

rm -f "$OUT"
ar rcs "$OUT" "$OBJ"
