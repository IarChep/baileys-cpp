#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>
#include "common.h"
#include "crypto/curve.h"

namespace wa::auth {

struct SignedPreKey {
  uint32_t keyId;
  crypto::KeyPair keyPair;
  Bytes signature;
};

struct SignalIdentity {
  std::string identifier;
  Bytes identifierKey;
};

struct Me {
  std::string id;
  std::optional<std::string> lid;
  std::optional<std::string> name;
};

struct AuthCreds {
  crypto::KeyPair noiseKey;
  crypto::KeyPair signedIdentityKey;
  SignedPreKey signedPreKey;
  uint32_t registrationId;
  std::string advSecretKey;  // base64
  std::optional<Me> me;
  std::optional<Bytes> account;  // ADVSignedDeviceIdentity bytes
  std::vector<SignalIdentity> signalIdentities;
  bool registered = false;
  std::optional<Bytes> routingInfo;
  std::optional<std::string> platform;  // from pair-success <platform name=...>
  uint32_t nextPreKeyId = 1;
  uint32_t firstUnuploadedPreKeyId = 1;
};

AuthCreds initAuthCreds();
uint32_t generateRegistrationId();  // 0..16383, port generics.ts:85
SignedPreKey signedKeyPair(const crypto::KeyPair& identity, uint32_t keyId);  // port crypto.ts
std::optional<AuthCreds> loadCreds(const std::string& path);
void saveCreds(const std::string& path, const AuthCreds& creds);

}  // namespace wa::auth
