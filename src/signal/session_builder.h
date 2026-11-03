#pragma once
#include <optional>

#include "wa_proto.h"
#include "signal/protocol_address.h"
#include "signal/session_record.h"
#include "signal/storage.h"

// Port of libsignal-node src/session_builder.js (X3DH session setup).
namespace wa::signal {

// A remote device's published keys (libsignal-node's `device` argument).
struct PreKeyBundle {
  struct SignedPreKey {
    uint32_t keyId = 0;
    Bytes publicKey;  // 33 bytes
    Bytes signature;
  };
  struct OneTimePreKey {
    uint32_t keyId = 0;
    Bytes publicKey;  // 33 bytes
  };
  uint32_t registrationId = 0;
  Bytes identityKey;  // 33 bytes
  SignedPreKey signedPreKey;
  std::optional<OneTimePreKey> preKey;
};

class SessionBuilder {
 public:
  SessionBuilder(SignalStorage& storage, ProtocolAddress address) : storage_(storage), addr_(std::move(address)) {}

  // Starts an outgoing session from the peer's bundle and stores it.
  // Unlike libsignal-node (which skips it), the signed-prekey signature is
  // verified, as X3DH requires; WhatsApp bundles are always signed.
  [[nodiscard]] Result<void> initOutgoing(const PreKeyBundle& device);

  // Adds the session described by an incoming PreKeySignalMessage to `record`.
  // Returns the one-time prekey id it consumed (0 = none), or nullopt when the
  // session already existed.
  [[nodiscard]] Result<std::optional<uint32_t>> initIncoming(SessionRecord& record,
                                                             const proto::PreKeySignalMessage& message);

  // Exposed for SessionCipher's ratchet steps and for tests.
  [[nodiscard]] static Result<void> calculateSendingRatchet(SessionEntry& session, const Bytes& remoteKey);

 private:
  Result<SessionEntry> initSession(bool isInitiator, const std::optional<KeyPair>& ourEphemeralKey,
                           std::optional<KeyPair> ourSignedKey, const Bytes& theirIdentityPubKey,
                           const std::optional<Bytes>& theirEphemeralPubKey, std::optional<Bytes> theirSignedPubKey,
                           std::optional<uint32_t> registrationId);

  SignalStorage& storage_;
  ProtocolAddress addr_;
};

}  // namespace wa::signal
