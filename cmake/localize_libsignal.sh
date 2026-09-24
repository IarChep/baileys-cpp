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
# -z noexecstack: some archive members lack .note.GNU-stack; without it the
# merged object would request an executable stack in every binary.
ld -r -z noexecstack --whole-archive "$RAW" -o "$OBJ"

# Localize EVERY defined global except a tiny keep-global allow-list. This is a
# complete-by-construction inversion of the old whitelist-of-crypto-prefixes,
# which missed ~441 BoringSSL globals sharing exact names with host libcrypto
# (PEM_*, d2i_*/i2d_* ASN.1, CMAC_*, DES_*, CONF_*, ENGINE_*, BUF_MEM_*, CMS_*).
# Keep global:
#   ^signal_  -- the FFI entry points our C++ calls (REQUIRED global).
#   ^__       -- compiler-rt / unwind / runtime builtins (keeping these global
#                must not break C++ runtime/unwinding). BoringSSL crypto never
#                uses the __ prefix, so this reintroduces no crypto collision.
# nm uppercase type letter == defined global/weak (T D B R W V ...); U == undefined.
nm "$OBJ" | awk '$2 ~ /^[A-TV-Z]$/ && $2 != "U" {print $3}' \
  | grep -vE '^(signal_|__)' \
  | sort -u > "$TMP/localize.txt"

objcopy --localize-symbols="$TMP/localize.txt" "$OBJ"

rm -f "$OUT"
ar rcs "$OUT" "$OBJ"
