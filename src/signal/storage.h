#pragma once
#include <cstdint>
#include <optional>
#include <string>

#include "signal/session_record.h"
#include "signal/signal_crypto.h"

namespace wa::signal {

// The storage contract libsignal-node's SessionBuilder/SessionCipher call into
// (Baileys implements it in Signal/libsignal.ts `signalStorage`).
//
// Calls are synchronous. libsignal-node serializes all work per address with
// queueJob(); here the caller must not run two SessionCipher operations for the
// same address concurrently (Baileys wraps them in a keys transaction).
class SignalStorage {
 public:
  virtual ~SignalStorage() = default;

  virtual KeyPair getOurIdentity() = 0;  // pubKey in 33-byte form
  virtual uint32_t getOurRegistrationId() = 0;
  // `name` is the address id for outgoing/decrypt checks and the full
  // "<id>.<device>" address for incoming prekey messages, as in libsignal-node.
  virtual bool isTrustedIdentity(const std::string& name, const Bytes& identityKey) = 0;

  // Errors are the key store's (it could not read or write).
  virtual Result<std::optional<SessionRecord>> loadSession(const std::string& address) = 0;
  virtual Result<void> storeSession(const std::string& address, const SessionRecord& record) = 0;

  virtual Result<std::optional<KeyPair>> loadPreKey(uint32_t keyId) = 0;
  virtual Result<void> removePreKey(uint32_t keyId) = 0;
  virtual std::optional<KeyPair> loadSignedPreKey(uint32_t keyId) = 0;
};

}  // namespace wa::signal
