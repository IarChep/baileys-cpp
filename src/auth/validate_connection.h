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

proto::ClientPayload generateRegistrationNode(const AuthCreds& creds, const Config& cfg);
proto::ClientPayload generateLoginNode(const std::string& userJid, const Config& cfg);

// EXACT string: "https://wa.me/settings/linked_devices#" + join([...],",")
std::string buildPairingQRData(const std::string& ref, const std::string& noiseKeyB64,
                               const std::string& identityKeyB64, const std::string& advB64,
                               const std::string& platformId);

// CompanionWebClientType enum-to-string (Chrome -> "1").
std::string getCompanionPlatformId(const std::array<std::string, 2>& browser);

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
Bytes encodeSignedDeviceIdentity(proto::ADVSignedDeviceIdentity account, bool includeSignatureKey);

PairingResult configureSuccessfulPairing(const binary::BinaryNode& stanza, const AuthCreds& creds);

}  // namespace wa::auth
