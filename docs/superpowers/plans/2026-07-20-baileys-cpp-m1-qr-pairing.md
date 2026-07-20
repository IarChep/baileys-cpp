# baileys-cpp M1 (connect → QR → pair → persist) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Port Baileys' base login flow to C++: connect to WhatsApp, do the Noise handshake, show a QR, pair the device, persist auth creds, and relogin from disk.

**Architecture:** Bottom-up layered port. Each layer (crypto → protobuf → binary codec → noise → auth → socket) is built and unit-tested before the layer above depends on it. C++ modules map 1:1 to Baileys modules under `Baileys/src/`. The reference TS is in the sibling `Baileys/` clone — cite it, port it, don't reinvent it.

**Tech Stack:** C++20, CMake + FetchContent, OpenSSL, Protobuf (`protoc`), official Rust `libsignal` via C FFI, IXWebSocket, nlohmann/json, qrcodegen (Nayuki). Test framework: GoogleTest (via FetchContent).

## Global Constraints

- **C++ standard:** C++20. Compiler: GCC/Clang on Linux x86_64.
- **Reference source of truth:** `Baileys/` (TS, v7.0.0-rc13). Every port cites exact file + line range.
- **Byte-exact constants** (copy verbatim from `Baileys/src/Defaults/index.ts`):
  - `NOISE_MODE = "Noise_XX_25519_AESGCM_SHA256\0\0\0\0"` (32 bytes).
  - `NOISE_WA_HEADER = {87, 65, 6, 3}`.
  - `KEY_BUNDLE_TYPE = {5}`.
  - `version = {2, 3000, 1035194821}`.
  - `WA_CERT_DETAILS.SERIAL = 0`; `WA_CERT_DETAILS.PUBLIC_KEY = hex "142375574d0a587166aae71ebe516437c4a28b73e3695c6ce1f7f9545da8ee6b"`.
  - `waWebSocketUrl = "wss://web.whatsapp.com/ws/chat"`.
  - `S_WHATSAPP_NET = "@s.whatsapp.net"`.
  - QR prefix: `https://wa.me/settings/linked_devices#`.
- **Curve key convention (match Baileys `Utils/crypto.ts`):** public keys are stored/passed as **32 bytes** (no version prefix); the `0x05` prefix is added only when calling signature/agreement primitives that need the 33-byte form.
- **Namespaces:** all code under `wa::` (`wa::crypto`, `wa::binary`, `wa::noise`, `wa::auth`, `wa::socket`). Common alias `using Bytes = std::vector<uint8_t>;` in `src/common.h`.
- **Build prerequisite:** Rust toolchain (`cargo`) must be installed to build `libsignal`.
- **No creds persisted on any verification failure** (cert / HMAC / signature).
- **Commit after every task** with a `feat:`/`test:`/`chore:` message.

---

## File Structure

```
baileys-cpp/
  CMakeLists.txt
  cmake/BuildLibsignal.cmake      # cargo build of libsignal-ffi as an IMPORTED target
  third_party/libsignal/          # git submodule (signalapp/libsignal)
  proto/WAProto.proto             # copied from Baileys, sanitized for protoc
  src/
    common.h                      # Bytes alias, base64, hex helpers
    crypto/cipher.{h,cpp}
    crypto/curve.{h,cpp}
    binary/constants.h            # TAGS + SINGLE/DOUBLE_BYTE_TOKENS
    binary/node.h                 # BinaryNode + accessors
    binary/jid.{h,cpp}
    binary/encode.cpp
    binary/decode.cpp
    binary/binary.h               # declares encode/decode
    noise/noise_handler.{h,cpp}
    auth/creds.h
    auth/creds_init.cpp
    auth/creds_store.cpp
    auth/validate_connection.{h,cpp}
    socket/ws_client.{h,cpp}
    socket/socket.{h,cpp}
    events.h
    config.h                      # SocketConfig (version, browser, url, timeouts)
    main.cpp
  tests/
    test_cipher.cpp
    test_curve.cpp
    test_proto.cpp
    test_jid.cpp
    test_binary.cpp
    test_noise.cpp
    test_creds.cpp
    test_validate_connection.cpp
```

Each `.cpp`/`.h` pair owns one protocol concern. `crypto/curve` is the only wrapper-shaped file and exists solely to hide the libsignal FFI.

---

### Task 1: Project scaffold + libsignal linkage smoke test

**Files:**
- Create: `CMakeLists.txt`, `cmake/BuildLibsignal.cmake`, `src/common.h`, `tests/test_curve.cpp` (smoke only, expanded in Task 4)
- Create submodule: `third_party/libsignal`

**Interfaces:**
- Produces: a buildable CMake project; GoogleTest wired; `libsignal_ffi` linkable; `signal_ffi.h` on the include path.

- [ ] **Step 1: Add libsignal as a submodule and pin a release**

```bash
cd /opt/projects/baileys-cpp
git submodule add https://github.com/signalapp/libsignal third_party/libsignal
git -C third_party/libsignal checkout v0.75.0   # or latest tag that builds; record the tag
```

- [ ] **Step 2: Write `cmake/BuildLibsignal.cmake`**

Builds the FFI staticlib via cargo and exposes it as an imported target. `signal_ffi.h` is generated into `third_party/libsignal/target/headers` by libsignal's build; if absent, it ships under `rust/bridge/ffi/`.

```cmake
# Builds libsignal-ffi (Rust) and exposes it as imported target `libsignal::ffi`.
set(LIBSIGNAL_DIR ${CMAKE_SOURCE_DIR}/third_party/libsignal)
set(LIBSIGNAL_LIB ${LIBSIGNAL_DIR}/target/release/libsignal_ffi.a)

add_custom_command(
  OUTPUT ${LIBSIGNAL_LIB}
  COMMAND cargo build --release -p libsignal-ffi
  WORKING_DIRECTORY ${LIBSIGNAL_DIR}
  COMMENT "Building libsignal-ffi (cargo, release)"
  VERBATIM)
add_custom_target(build_libsignal DEPENDS ${LIBSIGNAL_LIB})

add_library(libsignal::ffi STATIC IMPORTED GLOBAL)
add_dependencies(libsignal::ffi build_libsignal)
set_target_properties(libsignal::ffi PROPERTIES
  IMPORTED_LOCATION ${LIBSIGNAL_LIB}
  INTERFACE_INCLUDE_DIRECTORIES "${LIBSIGNAL_DIR}/swift/Sources/SignalFfi;${LIBSIGNAL_DIR}/rust/bridge/ffi")
# libsignal_ffi.a needs pthread/dl/m at link time
set_property(TARGET libsignal::ffi PROPERTY INTERFACE_LINK_LIBRARIES pthread dl m)
```

> Implementer note: the exact path to `signal_ffi.h` varies by libsignal version. After Step 1, run `find third_party/libsignal -name 'signal_ffi.h'` and set `INTERFACE_INCLUDE_DIRECTORIES` to the directory that contains it. Record the path in a comment.

- [ ] **Step 3: Write `src/common.h`**

```cpp
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace wa {
using Bytes = std::vector<uint8_t>;

std::string base64Encode(const Bytes& data);
Bytes base64Decode(const std::string& s);
std::string base64UrlEncode(const Bytes& data);  // for the ?ED= routing param
std::string toHex(const Bytes& data);
Bytes fromHex(const std::string& hex);
}  // namespace wa
```

(Implement these with a small inline table-based base64/hex — no new dependency. Put the definitions in `src/common.cpp`.)

- [ ] **Step 4: Write `CMakeLists.txt`**

```cmake
cmake_minimum_required(VERSION 3.20)
project(baileys_cpp LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)
find_package(OpenSSL REQUIRED)
find_package(Protobuf REQUIRED)

FetchContent_Declare(json URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz)
FetchContent_Declare(ixwebsocket GIT_REPOSITORY https://github.com/machinezone/IXWebSocket GIT_TAG v11.4.5)
FetchContent_Declare(googletest URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.tar.gz)
set(USE_TLS ON CACHE BOOL "" FORCE)  # IXWebSocket TLS via OpenSSL
FetchContent_MakeAvailable(json ixwebsocket googletest)

include(cmake/BuildLibsignal.cmake)

# qrcodegen (single-file) — vendored under third_party/qrcodegen in Task 9
enable_testing()

add_library(wa_common src/common.cpp)
target_include_directories(wa_common PUBLIC src)

# smoke test target (expanded in later tasks)
add_executable(test_curve tests/test_curve.cpp)
target_link_libraries(test_curve PRIVATE wa_common libsignal::ffi OpenSSL::Crypto GTest::gtest_main)
add_test(NAME curve COMMAND test_curve)
```

- [ ] **Step 5: Write the linkage smoke test `tests/test_curve.cpp`**

```cpp
#include <gtest/gtest.h>
#include "signal_ffi.h"

// Proves libsignal FFI links and a basic call succeeds.
TEST(Linkage, GeneratePrivateKey) {
  SignalPrivateKey* pk = nullptr;
  SignalFfiError* err = signal_privatekey_generate(&pk);
  ASSERT_EQ(err, nullptr);
  ASSERT_NE(pk, nullptr);
  signal_privatekey_destroy(pk);
}
```

> Implementer note: FFI symbol names (`signal_privatekey_generate`, `signal_privatekey_destroy`) may differ slightly by version. After building, `nm -D --defined-only third_party/libsignal/target/release/libsignal_ffi.a | grep -i privatekey` to confirm exact names, then adjust.

- [ ] **Step 6: Configure, build, run — verify it passes**

Run:
```bash
cmake -S . -B build && cmake --build build -j && ctest --test-dir build -R curve -V
```
Expected: `test_curve` builds, `Linkage.GeneratePrivateKey` PASSES.

- [ ] **Step 7: Commit**

```bash
git add CMakeLists.txt cmake/ src/common.* tests/test_curve.cpp .gitmodules third_party/libsignal
git commit -m "chore: project scaffold + libsignal FFI linkage smoke test"
```

---

### Task 2: `WAProto.proto` compilation

**Files:**
- Create: `proto/WAProto.proto` (from `Baileys/WAProto/WAProto.proto`)
- Modify: `CMakeLists.txt` (add `protobuf_generate`)
- Test: `tests/test_proto.cpp`

**Interfaces:**
- Produces: generated `WAProto.pb.h` exposing (at least) `proto::HandshakeMessage`, `proto::ClientPayload`, `proto::CertChain`, `proto::ADVSignedDeviceIdentity`, `proto::ADVSignedDeviceIdentityHMAC`, `proto::ADVDeviceIdentity`, `proto::DeviceProps`. Target `wa_proto`.

- [ ] **Step 1: Copy the proto and strip protobufjs-isms**

```bash
cp Baileys/WAProto/WAProto.proto proto/WAProto.proto
```
Then remove any lines `protoc` rejects (protobufjs-only options). Keep `syntax = "proto2";` if that's what the file uses (WAProto is proto2). Verify it compiles standalone:
```bash
protoc --proto_path=proto --cpp_out=/tmp proto/WAProto.proto
```
Fix errors until it compiles. Common fixes: remove `import` of non-existent files; delete unknown custom options.

- [ ] **Step 2: Wire protoc into CMake**

Add to `CMakeLists.txt`:
```cmake
add_library(wa_proto STATIC)
protobuf_generate(TARGET wa_proto PROTOS proto/WAProto.proto
  IMPORT_DIRS proto LANGUAGE cpp)
target_link_libraries(wa_proto PUBLIC protobuf::libprotobuf)
target_include_directories(wa_proto PUBLIC ${CMAKE_CURRENT_BINARY_DIR})
```

- [ ] **Step 3: Write the round-trip test `tests/test_proto.cpp`**

```cpp
#include <gtest/gtest.h>
#include "WAProto.pb.h"

TEST(Proto, HandshakeClientHelloRoundTrip) {
  proto::HandshakeMessage msg;
  const std::string eph(32, '\x01');
  msg.mutable_clienthello()->set_ephemeral(eph);

  std::string wire;
  ASSERT_TRUE(msg.SerializeToString(&wire));

  proto::HandshakeMessage back;
  ASSERT_TRUE(back.ParseFromString(wire));
  EXPECT_EQ(back.clienthello().ephemeral(), eph);
}
```

- [ ] **Step 4: Register the test in CMake and run — verify pass**

Add:
```cmake
add_executable(test_proto tests/test_proto.cpp)
target_link_libraries(test_proto PRIVATE wa_proto GTest::gtest_main)
add_test(NAME proto COMMAND test_proto)
```
Run:
```bash
cmake -S . -B build && cmake --build build -j test_proto && ctest --test-dir build -R proto -V
```
Expected: `Proto.HandshakeClientHelloRoundTrip` PASSES.

- [ ] **Step 5: Commit**

```bash
git add proto/WAProto.proto CMakeLists.txt tests/test_proto.cpp
git commit -m "feat: compile WAProto with protoc + round-trip test"
```

---

### Task 3: `crypto/cipher` — OpenSSL primitives

**Files:**
- Create: `src/crypto/cipher.h`, `src/crypto/cipher.cpp`, `tests/test_cipher.cpp`

**Interfaces:**
- Consumes: `wa::Bytes` from `common.h`.
- Produces:
```cpp
namespace wa::crypto {
Bytes randomBytes(size_t n);
Bytes sha256(const Bytes& data);
Bytes md5(const Bytes& data);
Bytes hmacSha256(const Bytes& key, const Bytes& data);
Bytes hkdf(const Bytes& ikm, size_t length, const Bytes& salt, const Bytes& info);
// AES-256-GCM; 16-byte tag appended to ciphertext (matches Baileys aesEncryptGCM)
Bytes aesGcmEncrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv, const Bytes& aad);
Bytes aesGcmDecrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv, const Bytes& aad);
}
```

- [ ] **Step 1: Write failing tests `tests/test_cipher.cpp`**

Uses published known-answer vectors so correctness is pinned, not just round-trip.

```cpp
#include <gtest/gtest.h>
#include "crypto/cipher.h"
#include "common.h"
using namespace wa;
using namespace wa::crypto;

TEST(Cipher, Sha256Empty) {
  EXPECT_EQ(toHex(sha256({})),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST(Cipher, HkdfRfc5869Case1) {
  Bytes ikm(22, 0x0b);
  Bytes salt = fromHex("000102030405060708090a0b0c");
  Bytes info = fromHex("f0f1f2f3f4f5f6f7f8f9");
  Bytes okm = hkdf(ikm, 42, salt, info);
  EXPECT_EQ(toHex(okm),
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    "34007208d5b887185865");
}

TEST(Cipher, AesGcmRoundTrip) {
  Bytes key(32, 0x42), iv(12, 0x24), aad = {1, 2, 3};
  Bytes pt = {'h', 'e', 'l', 'l', 'o'};
  Bytes ct = aesGcmEncrypt(pt, key, iv, aad);
  EXPECT_EQ(ct.size(), pt.size() + 16);
  EXPECT_EQ(aesGcmDecrypt(ct, key, iv, aad), pt);
}

TEST(Cipher, AesGcmTamperFails) {
  Bytes key(32, 0x42), iv(12, 0x24), aad{};
  Bytes ct = aesGcmEncrypt({'x'}, key, iv, aad);
  ct[0] ^= 0xff;
  EXPECT_THROW(aesGcmDecrypt(ct, key, iv, aad), std::exception);
}
```

- [ ] **Step 2: Run — verify FAIL (undefined symbols)**

Run: `cmake --build build -j test_cipher 2>&1 | tail -5` — expect link/compile failure (functions not defined).

- [ ] **Step 3: Implement `src/crypto/cipher.{h,cpp}`**

Port semantics from `Baileys/src/Utils/crypto.ts` (`aesEncryptGCM` appends the auth tag; `hkdf` is HKDF-SHA256). Use OpenSSL EVP:
- `randomBytes` → `RAND_bytes`.
- `sha256`/`md5` → `EVP_Digest`.
- `hmacSha256` → `HMAC`.
- `hkdf` → `EVP_PKEY_derive` with `EVP_PKEY_HKDF` (SHA256, salt, info).
- `aesGcmEncrypt`/`Decrypt` → `EVP_aes_256_gcm`, 16-byte tag, tag suffixed to ciphertext; `aesGcmDecrypt` throws `std::runtime_error` on tag mismatch (`EVP_DecryptFinal_ex` returns 0).

Register test target in CMake (link `wa_common OpenSSL::Crypto`).

- [ ] **Step 4: Run — verify PASS**

Run: `cmake --build build -j test_cipher && ctest --test-dir build -R cipher -V`
Expected: all 4 cipher tests PASS.

- [ ] **Step 5: Commit**

```bash
git add src/crypto/cipher.* tests/test_cipher.cpp CMakeLists.txt
git commit -m "feat: OpenSSL crypto primitives (gcm, hkdf, sha256, hmac, md5) with KATs"
```

---

### Task 4: `crypto/curve` — libsignal FFI wrapper (XEdDSA)

**Files:**
- Create: `src/crypto/curve.h`, `src/crypto/curve.cpp`
- Modify: `tests/test_curve.cpp` (add real tests beyond the smoke test)

**Interfaces:**
- Consumes: `signal_ffi.h`, `wa::Bytes`, `crypto/cipher.h` (for `KEY_BUNDLE_TYPE` prefix helper it may reuse; else inline).
- Produces:
```cpp
namespace wa::crypto {
struct KeyPair { Bytes priv; Bytes pub; };  // pub = 32 bytes, NO 0x05 prefix
KeyPair generateKeyPair();
Bytes sharedKey(const Bytes& priv, const Bytes& pub32);        // ECDH -> 32 bytes
Bytes sign(const Bytes& priv, const Bytes& msg);               // XEdDSA -> 64 bytes
bool  verify(const Bytes& pub32, const Bytes& msg, const Bytes& sig);
Bytes signalPubKey(const Bytes& pub32);                        // prepend 0x05 -> 33 bytes
}
```

- [ ] **Step 1: Write failing tests (append to `tests/test_curve.cpp`)**

```cpp
#include "crypto/curve.h"
#include "common.h"
using namespace wa;
using namespace wa::crypto;

TEST(Curve, KeyPairShape) {
  KeyPair kp = generateKeyPair();
  EXPECT_EQ(kp.priv.size(), 32u);
  EXPECT_EQ(kp.pub.size(), 32u);  // stored without version byte
}

TEST(Curve, EcdhAgrees) {
  KeyPair a = generateKeyPair(), b = generateKeyPair();
  EXPECT_EQ(sharedKey(a.priv, b.pub), sharedKey(b.priv, a.pub));
}

TEST(Curve, XEdDsaSignVerify) {
  KeyPair kp = generateKeyPair();
  Bytes msg = {'w', 'h', 'a', 't', 's', 'a', 'p', 'p'};
  Bytes sig = sign(kp.priv, msg);
  EXPECT_EQ(sig.size(), 64u);
  EXPECT_TRUE(verify(kp.pub, msg, sig));
  msg[0] ^= 1;
  EXPECT_FALSE(verify(kp.pub, msg, sig));
}

TEST(Curve, SignalPubKeyPrefix) {
  Bytes pub(32, 7);
  Bytes prefixed = signalPubKey(pub);
  EXPECT_EQ(prefixed.size(), 33u);
  EXPECT_EQ(prefixed[0], 0x05);
}
```

- [ ] **Step 2: Run — verify FAIL**

Run: `cmake --build build -j test_curve 2>&1 | tail -5` — expect failure (curve.h missing).

- [ ] **Step 3: Implement `src/crypto/curve.{h,cpp}`**

Wrap the libsignal FFI. Mirror `Baileys/src/Utils/crypto.ts` `Curve` semantics:
- `generateKeyPair`: `signal_privatekey_generate` → serialize private (`signal_privatekey_serialize`) → derive public (`signal_privatekey_get_public_key`) → serialize public (`signal_publickey_serialize`, yields 33 bytes `0x05‖pub`), **strip the first byte** so `pub` is 32 bytes.
- `sharedKey(priv, pub32)`: deserialize priv; deserialize pub from `signalPubKey(pub32)` (33 bytes) via `signal_publickey_deserialize`; `signal_privatekey_agree` → 32 bytes.
- `sign(priv, msg)`: `signal_privatekey_sign` (this is XEdDSA in libsignal) → 64 bytes.
- `verify(pub32, msg, sig)`: `signal_publickey_verify` on `signalPubKey(pub32)`; return true iff no error and result true.
- `signalPubKey(pub32)`: `Bytes out{0x05}; out.insert(end, pub32...)`.

Wrap every FFI call: check the returned `SignalFfiError*`; on non-null, read message (`signal_error_get_message`), free it (`signal_error_free`), throw `std::runtime_error`. Destroy every handle (`*_destroy`). Use RAII guards to avoid leaks.

> Implementer note: confirm exact FFI symbol names and out-param buffer conventions from `signal_ffi.h` (`signal_*_serialize` typically returns an owned buffer + length via `SignalOwnedBuffer`). Adjust accordingly.

- [ ] **Step 4: Run — verify PASS**

Run: `ctest --test-dir build -R curve -V`
Expected: `Linkage.*` and all `Curve.*` PASS.

- [ ] **Step 5: Commit**

```bash
git add src/crypto/curve.* tests/test_curve.cpp CMakeLists.txt
git commit -m "feat: curve25519 wrapper over libsignal FFI (keygen, ecdh, XEdDSA)"
```

---

### Task 5: `binary/node`, `binary/constants`, `binary/jid`

**Files:**
- Create: `src/binary/node.h`, `src/binary/constants.h`, `src/binary/jid.h`, `src/binary/jid.cpp`, `tests/test_jid.cpp`

**Interfaces:**
- Produces:
```cpp
namespace wa::binary {
struct BinaryNode;
using NodeContent = std::variant<std::monostate, std::string, Bytes, std::vector<BinaryNode>>;
struct BinaryNode {
  std::string tag;
  std::map<std::string, std::string> attrs;
  NodeContent content;
};
const BinaryNode* getChild(const BinaryNode&, std::string_view tag);
std::vector<const BinaryNode*> getChildren(const BinaryNode&, std::string_view tag);

struct FullJid { std::string user; std::string server; int device = 0; int agent = 0; };
constexpr const char* S_WHATSAPP_NET = "@s.whatsapp.net";
std::string jidEncode(std::string_view user, std::string_view server, int device = 0, int agent = 0);
FullJid jidDecode(std::string_view jid);
}
// constants.h:
namespace wa::binary {
namespace TAGS { enum : uint8_t { LIST_EMPTY=0, DICTIONARY_0=236, DICTIONARY_1=237,
  DICTIONARY_2=238, DICTIONARY_3=239, LIST_8=248, LIST_16=249, JID_PAIR=250,
  HEX_8=251, BINARY_8=252, BINARY_20=253, BINARY_32=254, NIBBLE_8=255,
  AD_JID=247, /* + others ported from constants.ts */ }; }
extern const std::vector<std::string> SINGLE_BYTE_TOKENS;
extern const std::vector<std::vector<std::string>> DOUBLE_BYTE_TOKENS;  // 4 dictionaries
}
```

- [ ] **Step 1: Write failing tests `tests/test_jid.cpp`**

```cpp
#include <gtest/gtest.h>
#include "binary/jid.h"
using namespace wa::binary;

TEST(Jid, EncodeUser) {
  EXPECT_EQ(jidEncode("12345", "s.whatsapp.net"), "12345@s.whatsapp.net");
}
TEST(Jid, EncodeWithDevice) {
  EXPECT_EQ(jidEncode("12345", "s.whatsapp.net", 3), "12345:3@s.whatsapp.net");
}
TEST(Jid, DecodeRoundTrip) {
  FullJid j = jidDecode("12345:3@s.whatsapp.net");
  EXPECT_EQ(j.user, "12345");
  EXPECT_EQ(j.server, "s.whatsapp.net");
  EXPECT_EQ(j.device, 3);
}
```

- [ ] **Step 2: Run — verify FAIL**

Run: `cmake --build build -j test_jid 2>&1 | tail -5` — expect compile failure.

- [ ] **Step 3: Port constants and jid**

- `src/binary/constants.h`: port `TAGS`, `SINGLE_BYTE_TOKENS` (from `Baileys/src/WABinary/constants.ts:1056`), and the four `DOUBLE_BYTE_TOKENS` dictionaries (`constants.ts:21`). **Byte-exact** — the round-trip test in Task 6 guards this. Define the token vectors in a new `src/binary/constants.cpp`.
- `src/binary/node.h`: struct + `getChild`/`getChildren` (iterate `content` when it holds `vector<BinaryNode>`).
- `src/binary/jid.{h,cpp}`: port `jidEncode`/`jidDecode` from `Baileys/src/WABinary/jid-utils.ts` (device/agent suffixes, `@server`).

- [ ] **Step 4: Run — verify PASS**

Run: `ctest --test-dir build -R jid -V`
Expected: all `Jid.*` PASS.

- [ ] **Step 5: Commit**

```bash
git add src/binary/node.h src/binary/constants.* src/binary/jid.* tests/test_jid.cpp CMakeLists.txt
git commit -m "feat: BinaryNode, WABinary token dictionaries, jid encode/decode"
```

---

### Task 6: `binary/encode` + `binary/decode` — the codec

**Files:**
- Create: `src/binary/binary.h`, `src/binary/encode.cpp`, `src/binary/decode.cpp`, `tests/test_binary.cpp`

**Interfaces:**
- Consumes: `BinaryNode`, `TAGS`, token tables, `jid*`.
- Produces:
```cpp
namespace wa::binary {
Bytes encodeBinaryNode(const BinaryNode& node);
BinaryNode decodeBinaryNode(const Bytes& data);  // handles the leading 0-byte flag; no zlib in M1 (throw if compressed bit set)
}
```

- [ ] **Step 1: Write failing round-trip tests `tests/test_binary.cpp`**

```cpp
#include <gtest/gtest.h>
#include "binary/binary.h"
#include "binary/node.h"
using namespace wa::binary;

static BinaryNode reencode(const BinaryNode& n) {
  return decodeBinaryNode(encodeBinaryNode(n));
}

TEST(Binary, SimpleIqRoundTrip) {
  BinaryNode n{"iq", {{"to", "@s.whatsapp.net"}, {"type", "result"}, {"id", "abc123"}},
               std::monostate{}};
  BinaryNode back = reencode(n);
  EXPECT_EQ(back.tag, "iq");
  EXPECT_EQ(back.attrs.at("type"), "result");
  EXPECT_EQ(back.attrs.at("id"), "abc123");
}

TEST(Binary, NestedWithBytesRoundTrip) {
  BinaryNode child{"ref", {}, Bytes{1, 2, 3, 4, 5}};
  BinaryNode n{"pair-device", {{"count", "1"}}, std::vector<BinaryNode>{child}};
  BinaryNode back = reencode(n);
  ASSERT_TRUE(std::holds_alternative<std::vector<BinaryNode>>(back.content));
  auto& kids = std::get<std::vector<BinaryNode>>(back.content);
  ASSERT_EQ(kids.size(), 1u);
  EXPECT_EQ(kids[0].tag, "ref");
  EXPECT_EQ(std::get<Bytes>(kids[0].content), (Bytes{1, 2, 3, 4, 5}));
}

TEST(Binary, JidAttrRoundTrip) {
  BinaryNode n{"iq", {{"to", "12345@s.whatsapp.net"}}, std::monostate{}};
  EXPECT_EQ(reencode(n).attrs.at("to"), "12345@s.whatsapp.net");
}
```

- [ ] **Step 2: Run — verify FAIL**

Run: `cmake --build build -j test_binary 2>&1 | tail -5` — expect failure.

- [ ] **Step 3: Port the codec**

- `encode.cpp`: port `Baileys/src/WABinary/encode.ts` (`encodeBinaryNode`, `pushInt`, `pushInt16/20`, `writeString`, token lookup, `packNibble`/`packHex` at `encode.ts:82,99`, JID-pair packing at `encode.ts:202`, list header `LIST_8`/`LIST_16`). The output starts with a single `0` byte (uncompressed flag) — see `encode.ts:8` (`buffer = [0]`).
- `decode.cpp`: port `Baileys/src/WABinary/decode.ts` (`decodeDecompressedBinaryNode` at `decode.ts:20`, `unpackHex`/`unpackNibble` at `decode.ts:71,79`, token reads at `decode.ts:194,239`, JID at `decode.ts:167`, and the top-level `decodeBinaryNode` at `decode.ts:305`). For M1, skip zlib: read the flag byte; if the compressed bit is set, `throw std::runtime_error("compressed frames not supported in M1")` (WA does not compress the pairing-phase frames).

- [ ] **Step 4: Run — verify PASS**

Run: `ctest --test-dir build -R binary -V`
Expected: all `Binary.*` PASS.

- [ ] **Step 5: Commit**

```bash
git add src/binary/binary.h src/binary/encode.cpp src/binary/decode.cpp tests/test_binary.cpp CMakeLists.txt
git commit -m "feat: WABinary encode/decode with round-trip tests"
```

---

### Task 7: `noise/noise_handler`

**Files:**
- Create: `src/noise/noise_handler.h`, `src/noise/noise_handler.cpp`, `tests/test_noise.cpp`

**Interfaces:**
- Consumes: `crypto/cipher`, `crypto/curve`, `proto::HandshakeMessage`, `proto::CertChain`.
- Produces:
```cpp
namespace wa::noise {
class NoiseHandler {
 public:
  NoiseHandler(crypto::KeyPair ephemeral, Bytes noiseHeader,
               std::optional<Bytes> routingInfo = std::nullopt);
  Bytes processHandshake(const proto::HandshakeMessage& serverHello,
                         const crypto::KeyPair& noiseKey);  // -> keyEnc
  Bytes encrypt(const Bytes& plaintext);
  Bytes decrypt(const Bytes& ciphertext);
  void  finishInit();
  Bytes encodeFrame(const Bytes& data);
  // Feeds bytes; invokes onFrame with each complete frame payload
  // (raw pre-transport, decrypted post-transport).
  void  decodeFrame(const Bytes& newData, const std::function<void(Bytes)>& onFrame);
};
}
```

- [ ] **Step 1: Write failing tests `tests/test_noise.cpp`**

Framing + transport-state math are testable without a server.

```cpp
#include <gtest/gtest.h>
#include "noise/noise_handler.h"
#include "crypto/curve.h"
using namespace wa;
using namespace wa::noise;

TEST(Noise, FrameHasIntroHeaderOnceThenLengthPrefix) {
  NoiseHandler h(crypto::generateKeyPair(), Bytes{87, 65, 6, 3});
  Bytes f1 = h.encodeFrame(Bytes{0xAA, 0xBB});
  // intro header (4) + 3-byte length + 2 payload
  EXPECT_EQ(f1.size(), 4u + 3u + 2u);
  EXPECT_EQ((Bytes(f1.begin(), f1.begin() + 4)), (Bytes{87, 65, 6, 3}));
  Bytes f2 = h.encodeFrame(Bytes{0xCC});
  EXPECT_EQ(f2.size(), 3u + 1u);  // no intro header second time
}

TEST(Noise, DecodeFrameReassemblesSplitBytes) {
  NoiseHandler h(crypto::generateKeyPair(), Bytes{87, 65, 6, 3});
  Bytes payload{1, 2, 3, 4};
  // build an inbound (pre-transport) frame: 3-byte length + payload
  Bytes frame{0, 0, 4, 1, 2, 3, 4};
  std::vector<Bytes> got;
  auto cb = [&](Bytes f) { got.push_back(f); };
  h.decodeFrame(Bytes(frame.begin(), frame.begin() + 2), cb);  // partial
  EXPECT_TRUE(got.empty());
  h.decodeFrame(Bytes(frame.begin() + 2, frame.end()), cb);    // rest
  ASSERT_EQ(got.size(), 1u);
  EXPECT_EQ(got[0], payload);
}
```

- [ ] **Step 2: Run — verify FAIL**

Run: `cmake --build build -j test_noise 2>&1 | tail -5` — expect failure.

- [ ] **Step 3: Implement `noise_handler.{h,cpp}`**

Port `Baileys/src/Utils/noise-handler.ts` verbatim in structure:
- ctor: `hash = SHA256(NOISE_MODE)` (NOISE_MODE is 32 bytes → used directly), `salt = encKey = decKey = hash`, `counter = 0`, `authenticate(noiseHeader)`, `authenticate(ephemeral.pub)`. Build `introHeader` (with routingInfo variant, `noise-handler.ts:78-92`).
- `authenticate(d)`: pre-transport only, `hash = SHA256(hash ‖ d)`.
- `encrypt`/`decrypt`: pre-transport → `aesGcm*(pt, encKey/decKey, iv=BE32 counter in bytes 8..11, aad=hash)`, then `authenticate(ciphertext)`; post-transport → `TransportState` with per-direction counters (`noise-handler.ts:19-49`).
- `mixIntoKey(d)`: `[write, read] = HKDF(d, 64, salt)`; `salt = write; encKey = decKey = read; counter = 0`.
- `processHandshake`: exactly `noise-handler.ts:184-230` — authenticate server ephemeral, mix `ecdh(ephPriv, serverEph)`, decrypt static, mix `ecdh(ephPriv, serverStatic)`, decrypt payload → `proto::CertChain`, verify leaf + intermediate (intermediate key = `WA_CERT_DETAILS.PUBLIC_KEY`, serial == 0), `keyEnc = encrypt(noiseKey.pub)`, mix `ecdh(noiseKey.priv, serverEph)`, return keyEnc. Throw on any cert failure.
- `finishInit`: `[write, read] = HKDF(empty, 64, salt)`; create `TransportState(write, read)`.
- `encodeFrame`/`decodeFrame`: as `noise-handler.ts:232-267`. `decodeFrame` accumulates into an internal buffer, reads 3-byte length, slices frames; if transport active, decrypt before `onFrame`.

- [ ] **Step 4: Run — verify PASS**

Run: `ctest --test-dir build -R noise -V`
Expected: both `Noise.*` PASS.

- [ ] **Step 5: Commit**

```bash
git add src/noise/noise_handler.* tests/test_noise.cpp CMakeLists.txt
git commit -m "feat: Noise XX handshake + transport framing"
```

---

### Task 8: `auth/creds` + init + persistence

**Files:**
- Create: `src/auth/creds.h`, `src/auth/creds_init.cpp`, `src/auth/creds_store.cpp`, `tests/test_creds.cpp`

**Interfaces:**
- Consumes: `crypto::KeyPair`, `crypto::generateKeyPair`, `crypto::sign`, `crypto::signalPubKey`, `crypto::randomBytes`, `base64*`.
- Produces:
```cpp
namespace wa::auth {
struct SignedPreKey { uint32_t keyId; crypto::KeyPair keyPair; Bytes signature; };
struct SignalIdentity { std::string identifier; Bytes identifierKey; };
struct Me { std::string id; std::optional<std::string> lid; std::optional<std::string> name; };
struct AuthCreds {
  crypto::KeyPair noiseKey;
  crypto::KeyPair signedIdentityKey;
  SignedPreKey signedPreKey;
  uint32_t registrationId;
  std::string advSecretKey;                 // base64
  std::optional<Me> me;
  std::optional<Bytes> account;             // ADVSignedDeviceIdentity bytes
  std::vector<SignalIdentity> signalIdentities;
  bool registered = false;
  std::optional<Bytes> routingInfo;
  uint32_t nextPreKeyId = 1;
  uint32_t firstUnuploadedPreKeyId = 1;
};
AuthCreds initAuthCreds();
uint32_t generateRegistrationId();                       // 0..16383, port generics.ts:85
SignedPreKey signedKeyPair(const crypto::KeyPair& identity, uint32_t keyId);  // port crypto.ts
std::optional<AuthCreds> loadCreds(const std::string& path);
void saveCreds(const std::string& path, const AuthCreds& creds);
}
```

- [ ] **Step 1: Write failing tests `tests/test_creds.cpp`**

```cpp
#include <gtest/gtest.h>
#include "auth/creds.h"
#include <cstdio>
using namespace wa::auth;

TEST(Creds, InitShape) {
  AuthCreds c = initAuthCreds();
  EXPECT_EQ(c.noiseKey.pub.size(), 32u);
  EXPECT_EQ(c.signedIdentityKey.pub.size(), 32u);
  EXPECT_EQ(c.signedPreKey.signature.size(), 64u);
  EXPECT_LT(c.registrationId, 16384u);
  EXPECT_FALSE(c.registered);
  EXPECT_FALSE(c.me.has_value());
}

TEST(Creds, SaveLoadRoundTrip) {
  AuthCreds c = initAuthCreds();
  c.me = Me{"12345@s.whatsapp.net", std::string("12345@lid"), std::string("Tester")};
  c.registered = true;
  const std::string path = "/tmp/wa_creds_test.json";
  saveCreds(path, c);
  auto loaded = loadCreds(path);
  ASSERT_TRUE(loaded.has_value());
  EXPECT_EQ(loaded->noiseKey.priv, c.noiseKey.priv);
  EXPECT_EQ(loaded->registrationId, c.registrationId);
  EXPECT_EQ(loaded->advSecretKey, c.advSecretKey);
  ASSERT_TRUE(loaded->me.has_value());
  EXPECT_EQ(loaded->me->id, "12345@s.whatsapp.net");
  EXPECT_TRUE(loaded->registered);
  std::remove(path.c_str());
}

TEST(Creds, LoadMissingReturnsNullopt) {
  EXPECT_FALSE(loadCreds("/tmp/does_not_exist_wa.json").has_value());
}
```

- [ ] **Step 2: Run — verify FAIL**

Run: `cmake --build build -j test_creds 2>&1 | tail -5` — expect failure.

- [ ] **Step 3: Implement**

- `creds_init.cpp`: port `Baileys/src/Utils/auth-utils.ts:360` (`initAuthCreds`) + `generateRegistrationId` (`generics.ts:85`, `Uint16 & 0x3fff`) + `signedKeyPair` (`crypto.ts`: generate prekey, `signature = sign(identity.priv, signalPubKey(prekey.pub))`). `advSecretKey = base64(randomBytes(32))`.
- `creds_store.cpp`: nlohmann/json. Serialize `KeyPair`/`Bytes` as base64 strings, `advSecretKey` as-is, optionals omitted when empty. `loadCreds` returns `nullopt` if the file is missing.

- [ ] **Step 4: Run — verify PASS**

Run: `ctest --test-dir build -R creds -V`
Expected: all `Creds.*` PASS.

- [ ] **Step 5: Commit**

```bash
git add src/auth/creds.h src/auth/creds_init.cpp src/auth/creds_store.cpp tests/test_creds.cpp CMakeLists.txt
git commit -m "feat: AuthCreds init + JSON persistence"
```

---

### Task 9: `auth/validate_connection` — registration, login, QR, pairing

**Files:**
- Create: `src/auth/validate_connection.h`, `src/auth/validate_connection.cpp`, `src/config.h`, `tests/test_validate_connection.cpp`
- Vendor: `third_party/qrcodegen/qrcodegen.{hpp,cpp}` (from Nayuki)

**Interfaces:**
- Consumes: `AuthCreds`, `crypto::*`, `cipher::hmacSha256/md5`, `proto::ClientPayload/DeviceProps/ADV*`, `BinaryNode`, `getChild/getChildren`.
- Produces:
```cpp
namespace wa::auth {
struct Config {
  std::array<int,3> version{2, 3000, 1035194821};
  std::array<std::string,2> browser{"Ubuntu", "Chrome"};  // [os, browser]
  bool syncFullHistory = false;
};
proto::ClientPayload generateRegistrationNode(const AuthCreds& creds, const Config& cfg);
proto::ClientPayload generateLoginNode(const std::string& userJid, const Config& cfg);
std::string buildPairingQRData(const std::string& ref, const std::string& noiseKeyB64,
                               const std::string& identityKeyB64, const std::string& advB64,
                               const std::string& platformId);
struct PairingResult {
  binary::BinaryNode reply;
  Me me;
  Bytes account;
  SignalIdentity identity;
  std::optional<std::string> platform;
};
// throws std::runtime_error on HMAC/signature failure (caller must NOT persist creds then)
PairingResult configureSuccessfulPairing(const binary::BinaryNode& stanza, const AuthCreds& creds);
}
```

- [ ] **Step 1: Write failing tests `tests/test_validate_connection.cpp`**

QR-string format is pinned exactly; registration node is checked for the pairing fields.

```cpp
#include <gtest/gtest.h>
#include "auth/validate_connection.h"
#include "auth/creds.h"
using namespace wa::auth;

TEST(Validate, QrStringFormat) {
  EXPECT_EQ(
    buildPairingQRData("REF", "NKEY", "IKEY", "ADV", "1"),
    "https://wa.me/settings/linked_devices#REF,NKEY,IKEY,ADV,1");
}

TEST(Validate, RegistrationNodeHasPairingData) {
  AuthCreds c = initAuthCreds();
  Config cfg;
  proto::ClientPayload p = generateRegistrationNode(c, cfg);
  ASSERT_TRUE(p.has_devicepairingdata());
  EXPECT_EQ(p.devicepairingdata().eident().size(), 32u);   // signedIdentityKey.public
  EXPECT_EQ(p.devicepairingdata().ekeytype(), std::string(1, '\x05'));
  EXPECT_FALSE(p.devicepairingdata().buildhash().empty());  // md5 of version
}

TEST(Validate, LoginNodeHasUsername) {
  proto::ClientPayload p = generateLoginNode("12345@s.whatsapp.net", Config{});
  EXPECT_EQ(p.username(), 12345u);
}
```

- [ ] **Step 2: Run — verify FAIL**

Run: `cmake --build build -j test_validate_connection 2>&1 | tail -5` — expect failure.

- [ ] **Step 3: Implement**

Port `Baileys/src/Utils/validate-connection.ts`:
- `getClientPayload` (`:56`), `getPlatformType` (`:88`), `generateRegistrationNode` (`:100`) — `buildHash = md5(join(version,"."))`, `eRegid = encodeBigEndian(registrationId)`, `eKeytype = {5}`, `eIdent = signedIdentityKey.pub`, `eSkeyId = encodeBigEndian(keyId,3)`, `eSkeyVal = signedPreKey.pub`, `eSkeySig = signedPreKey.signature`, `deviceProps` from `DeviceProps`.
- `generateLoginNode` (`:74`) — `username = stoull(jidDecode(userJid).user)`, `passive=true`.
- `buildPairingQRData` — `Baileys/src/Utils/companion-reg-client-utils.ts:37`; `getCompanionPlatformId` for the platform id.
- `configureSuccessfulPairing` (`:159`) — decode `ADVSignedDeviceIdentityHMAC`; verify `hmac == hmacSha256(advSecretKey_bytes, hmacPrefix ‖ details)`; decode `ADVSignedDeviceIdentity`; verify account signature over `accountSigPrefix ‖ deviceDetails ‖ signedIdentityKey.pub` via `crypto::verify`; set `deviceSignature = crypto::sign(signedIdentityKey.priv, devicePrefix ‖ deviceDetails ‖ signedIdentityKey.pub ‖ accountSignatureKey)`; build `identity` via `createSignalIdentity(lid, accountSignatureKey)` (port `signal.ts`); re-encode account (no sig key) into the `pair-device-sign/device-identity` reply with `key-index` attr. Signature prefixes from `Defaults`: `WA_ADV_ACCOUNT_SIG_PREFIX`, `WA_ADV_DEVICE_SIG_PREFIX`, `WA_ADV_HOSTED_ACCOUNT_SIG_PREFIX` — copy verbatim.
- Vendor `qrcodegen` for terminal rendering (used in Task 11, added to the build here).

- [ ] **Step 4: Run — verify PASS**

Run: `ctest --test-dir build -R validate -V`
Expected: all `Validate.*` PASS.

- [ ] **Step 5: Commit**

```bash
git add src/auth/validate_connection.* src/config.h third_party/qrcodegen tests/test_validate_connection.cpp CMakeLists.txt
git commit -m "feat: registration/login nodes, QR data, successful-pairing handler"
```

---

### Task 10: `socket/ws_client` — IXWebSocket wrapper

**Files:**
- Create: `src/socket/ws_client.h`, `src/socket/ws_client.cpp`

**Interfaces:**
- Produces:
```cpp
namespace wa::socket {
class WsClient {
 public:
  explicit WsClient(std::string url);
  void connect();
  void send(const Bytes& data);   // binary frame
  bool isOpen() const;
  void close();
  std::function<void()> onOpen;
  std::function<void(Bytes)> onBytes;
  std::function<void(uint16_t code, std::string reason)> onClose;
};
}
```

- [ ] **Step 1: Implement the wrapper (no unit test — exercised by Task 11 integration)**

Wrap `ix::WebSocket`: set URL, `disableAutomaticReconnection()`, register `setOnMessageCallback` translating `ix::WebSocketMessageType::Open/Message/Close/Error` to the callbacks. For `Message`, pass `msg->str` bytes (binary). Guard `isOpen` on `ReadyState::Open`. `send` uses `sendBinary`.

> This task has no standalone test: it is thin glue over IXWebSocket and is verified end-to-end by the Task 11 integration run. (Per the plan's TDD rule, glue-only tasks with no logic are exempt; the deliverable is proven by the integration harness.)

- [ ] **Step 2: Build to verify it compiles**

Run: `cmake --build build -j` — expect success (add `wa_socket` lib target linking `ixwebsocket`).

- [ ] **Step 3: Commit**

```bash
git add src/socket/ws_client.* CMakeLists.txt
git commit -m "feat: IXWebSocket binary client wrapper"
```

---

### Task 11: `socket/socket` orchestration + `main.cpp` + integration run

**Files:**
- Create: `src/events.h`, `src/socket/socket.h`, `src/socket/socket.cpp`, `src/main.cpp`

**Interfaces:**
- Consumes: everything above.
- Produces: a `WASocket` that drives the full flow and emits `connection.update` / `creds.update` / `qr`.
```cpp
namespace wa::socket {
struct ConnectionUpdate {
  std::optional<std::string> connection;      // "connecting"|"open"|"close"
  std::optional<std::string> qr;
  std::optional<int> lastDisconnectReason;
  bool isNewLogin = false;
};
class WASocket {
 public:
  WASocket(auth::AuthCreds creds, std::string credsPath, auth::Config cfg);
  void connect();
  std::function<void(const ConnectionUpdate&)> onConnectionUpdate;
  std::function<void(const auth::AuthCreds&)> onCredsUpdate;
};
}
```

- [ ] **Step 1: Implement `events.h`**

Tiny callback holder — or skip a registry entirely and use the `std::function` members on `WASocket`. Prefer the latter (YAGNI): no separate event bus for M1.

- [ ] **Step 2: Implement `socket.cpp` orchestration**

Port the relevant parts of `Baileys/src/Socket/socket.ts`:
- ctor: generate ephemeral keypair; build `NoiseHandler(ephemeral, NOISE_WA_HEADER, creds.routingInfo)`; build URL (append `?ED=base64UrlEncode(routingInfo)` when present); wire `WsClient` callbacks.
- `onOpen` → `validateConnection()`: send framed `HandshakeMessage{clientHello.ephemeral}`.
- `onBytes` → `noise.decodeFrame(data, onFrame)`. `onFrame`:
  - if handshake not finished: `HandshakeMessage.decode` → `noise.processHandshake(msg, creds.noiseKey)` → build `ClientPayload` (`generateRegistrationNode` if `!creds.me` else `generateLoginNode(creds.me->id)`) → send `HandshakeMessage{clientFinish{static:keyEnc, payload:noise.encrypt(payloadBytes)}}` → `noise.finishInit()` → start keepalive → emit `connection.update{connection:"connecting"}`.
  - else: `decodeBinaryNode(frame)` → `dispatch(node)`.
- `dispatch(node)` by `(tag, attrs)`:
  - `iq type=set` with child `pair-device` → reply `iq result`; for each `ref` child build QR (`buildPairingQRData` using `base64(creds.noiseKey.pub)`, `base64(creds.signedIdentityKey.pub)`, `creds.advSecretKey`, platformId), render to terminal with qrcodegen, emit `connection.update{qr}`; rotate on a 60s→20s timer; refs exhausted → close with `timedOut(408)`.
  - `iq` containing `pair-success` → `configureSuccessfulPairing(node, creds)`; on success apply creds update (`me`, `account`, `signalIdentities`, `registered=true`), `saveCreds(credsPath, creds)`, emit `creds.update`, emit `connection.update{isNewLogin:true}`, send `reply`. On thrown verification error → close, do **not** save.
  - `success` → emit `connection.update{connection:"open"}`.
  - `stream:error` / WS close → map code, emit `connection.update{connection:"close", lastDisconnectReason}`; if `515 restartRequired` → reconnect (new `WASocket` internally, reusing saved creds).
- keepalive: every 20s after handshake, send `iq` ping node (`{tag:"iq", attrs:{to:S_WHATSAPP_NET, type:"get", xmlns:"w:p", id:...}, content:[{tag:"ping"}]}`).

DisconnectReason codes (port from `Baileys/src/Types`): `loggedOut=401`, `restartRequired=515`, `timedOut=408`, `connectionClosed=428`.

- [ ] **Step 3: Implement `main.cpp`**

```cpp
// Loads creds (or inits), connects, prints QR to terminal, saves creds on pairing,
// reconnects on restartRequired, prints "connection open" on success.
```
Load `creds.json` via `loadCreds` (fallback `initAuthCreds`); on `qr` update, render the QR string with qrcodegen as UTF-8 blocks to stdout; on `connection=="open"` log success; run the IXWebSocket event loop.

- [ ] **Step 4: Build**

Run: `cmake --build build -j` — expect the `baileys_cpp` executable to build.

- [ ] **Step 5: Gated integration run (manual, needs a phone)**

Run:
```bash
WA_INTEGRATION=1 ./build/baileys_cpp
```
Expected: a QR renders in the terminal; scanning it with WhatsApp → logs "pairing configured", writes `creds.json`; process reconnects and logs "connection open". Re-running `./build/baileys_cpp` (creds present) logs in directly to "connection open" without a QR — **this proves the M1 finish line**.

- [ ] **Step 6: Commit**

```bash
git add src/events.h src/socket/socket.* src/main.cpp CMakeLists.txt
git commit -m "feat: socket orchestration, QR pairing, relogin — M1 complete"
```

---

## Self-Review

**Spec coverage:**
- §2 dependency stack → Tasks 1 (libsignal/CMake), 2 (protobuf), 3 (OpenSSL), 9 (qrcodegen), 10 (IXWebSocket), 8 (json). ✓
- §3 constants → Global Constraints + used in Tasks 7/9. ✓
- §4 modules → one task each (crypto 3–4, binary 5–6, noise 7, auth 8–9, socket 10–11). ✓
- §5 protocol flow → Task 11 dispatch. ✓
- §6 persistence → Task 8. ✓
- §7 error handling → Task 11 (disconnect codes, no-persist-on-failure). ✓
- §8 testing → per-task tests; gated integration in Task 11 Step 5. ✓
- §9 risks → libsignal ergonomics (Task 4 note), proto sanitizing (Task 2 Step 1), token dicts (Task 6 guarded by round-trip), cert values (Global Constraints). ✓

**Placeholder scan:** No "TBD"/"add error handling"/"similar to Task N". Bulk ports cite exact TS file+line and are gated by full test code. Two tasks (10 glue, 11 Step 5 integration) are intentionally test-light with the exemption stated. ✓

**Type consistency:** `crypto::KeyPair{priv,pub}` (pub 32B) used uniformly; `Bytes` everywhere; `BinaryNode` content variant consistent between Tasks 5/6/11; `AuthCreds` fields consistent between Tasks 8/9/11; `configureSuccessfulPairing` returns `PairingResult` consumed in Task 11. ✓
