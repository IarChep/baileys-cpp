#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "common.h"
#include "crypto/curve.h"
#include "wa_error.h"

// Types/Auth.ts AuthenticationCreds. creds.json uses Baileys' own JSON shape
// (BufferJSON buffers), so it is interchangeable with useMultiFileAuthState.
namespace wa::auth {

struct SignedPreKey {
  uint32_t keyId = 0;
  crypto::KeyPair keyPair;
  Bytes signature;
  std::optional<int64_t> timestampS;
};

struct SignalIdentity {  // identifier = libsignal ProtocolAddress {name, deviceId}
  std::string name;
  uint32_t deviceId = 0;
  Bytes identifierKey;  // 33-byte 0x05-prefixed
};

struct Me {  // Types/Contact.ts subset kept in creds
  std::string id;
  std::optional<std::string> lid;
  std::optional<std::string> name;
  std::optional<std::string> notify;
  std::optional<std::string> verifiedName;
};

struct AccountSettings {
  bool unarchiveChats = false;
  std::optional<std::string> defaultDisappearingModeJson;  // raw JSON object, kept as-is
};

struct AuthCreds {
  crypto::KeyPair noiseKey;
  crypto::KeyPair pairingEphemeralKeyPair;
  crypto::KeyPair signedIdentityKey;
  SignedPreKey signedPreKey;
  uint32_t registrationId = 0;
  std::string advSecretKey;  // base64

  std::optional<Me> me;
  std::optional<Bytes> account;  // serialized ADVSignedDeviceIdentity
  std::vector<SignalIdentity> signalIdentities;
  std::optional<std::string> myAppStateKeyId;
  uint32_t firstUnuploadedPreKeyId = 1;
  uint32_t nextPreKeyId = 1;

  std::optional<int64_t> lastAccountSyncTimestamp;
  std::optional<std::string> platform;

  std::string processedHistoryMessagesJson = "[]";  // MinimalMessage[] (raw JSON)
  uint32_t accountSyncCounter = 0;
  AccountSettings accountSettings;
  bool registered = false;
  std::optional<std::string> pairingCode;
  std::optional<std::string> lastPropHash;
  std::optional<Bytes> routingInfo;
  std::optional<std::string> additionalDataJson;  // raw JSON, kept as-is
};

[[nodiscard]] AuthCreds initAuthCreds();
[[nodiscard]] uint32_t generateRegistrationId();                                            // 14 bits, generics.ts
[[nodiscard]] SignedPreKey signedKeyPair(const crypto::KeyPair& identity, uint32_t keyId);  // crypto.ts

// JSON (de)serialization. fromJson also reads the M1-era format (plain base64
// strings, serialized `account`, string `identifier`).
// Malformed JSON (read, or in a raw *Json field when writing) is an error 400.
[[nodiscard]] Result<std::string> credsToJson(const AuthCreds& creds);
[[nodiscard]] Result<AuthCreds> credsFromJson(std::string_view text);

// creds.json convenience (atomic write, mode 0600). loadCreds: nullopt if missing,
// an error if present but unreadable as creds.
[[nodiscard]] Result<std::optional<AuthCreds>> loadCreds(const std::string& path);
Result<void> saveCreds(const std::string& path, const AuthCreds& creds);

}  // namespace wa::auth
