#pragma once
#include <optional>
#include <string>

#include "WAProto.pb.h"
#include "auth/creds.h"
#include "binary/node.h"
#include "common.h"
#include "config.h"

namespace wa::auth {

// Ported from Baileys/src/Utils/validate-connection.ts + companion-reg-client-utils.ts.

[[nodiscard]] proto::ClientPayload generateRegistrationNode(const AuthCreds& creds, const Config& cfg);
[[nodiscard]] proto::ClientPayload generateLoginNode(const std::string& userJid, const Config& cfg);

// EXACT string: "https://wa.me/settings/linked_devices#" + join([...],",")
[[nodiscard]] std::string buildPairingQRData(const std::string& ref, const std::string& noiseKeyB64,
                                             const std::string& identityKeyB64, const std::string& advB64,
                                             const std::string& platformId);

// browser-utils.ts getPlatformId: DeviceProps.PlatformType number of the
// browser name ("chrome" -> "1"), "1" when unknown.
[[nodiscard]] std::string getPlatformId(const std::string& browser);

// CompanionWebClientType enum-to-string (Chrome -> "1").
[[nodiscard]] std::string getCompanionPlatformId(const std::array<std::string, 2>& browser);

// ---- pairing-code login (link code) ----
// generics.ts bytesToCrockford (alphabet without 0, I, O, U)
[[nodiscard]] std::string bytesToCrockford(const Bytes& data);
// crypto.ts derivePairingCodeKey: PBKDF2-SHA256(code, salt, 2 << 16, 32)
[[nodiscard]] Bytes derivePairingCodeKey(const std::string& pairingCode, const Bytes& salt);
// socket.ts generatePairingKey: salt(32) + iv(16) + AES-CTR(pairing ephemeral pub)
[[nodiscard]] Bytes wrapCompanionEphemeralPub(const std::string& pairingCode, const Bytes& ephemeralPub);
// messages-recv.ts decipherLinkPublicKey: the phone's wrapped ephemeral key
[[nodiscard]] Bytes unwrapPrimaryEphemeralPub(const std::string& pairingCode, const Bytes& wrapped);
// messages-recv.ts link_code_companion_reg: the companion_finish key bundle
// and the new ADV secret. Throws when the phone's data is malformed.
struct CompanionFinish {
  Bytes wrappedKeyBundle;    // linkCodeSalt + iv + AES-GCM(identity pub + primary identity pub + random)
  std::string advSecretKey;  // base64
};
[[nodiscard]] CompanionFinish companionFinish(const AuthCreds& creds, const Bytes& primaryIdentityPub,
                                              const Bytes& wrappedPrimaryEphemeralPub);

struct PairingResult {
  binary::BinaryNode reply;
  Me me;
  Bytes account;  // serialized ADVSignedDeviceIdentity
  SignalIdentity identity;
  std::optional<std::string> platform;
};

// SECURITY CRITICAL: verifies HMAC + account signature. Throws std::runtime_error
// on any verification failure; the caller must NOT persist creds in that case.
// validate-connection.ts encodeSignedDeviceIdentity.
[[nodiscard]] Bytes encodeSignedDeviceIdentity(proto::ADVSignedDeviceIdentity account, bool includeSignatureKey);

[[nodiscard]] PairingResult configureSuccessfulPairing(const binary::BinaryNode& stanza, const AuthCreds& creds);

}  // namespace wa::auth
