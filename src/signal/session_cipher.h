#pragma once
#include <optional>

#include "signal/protocol_address.h"
#include "signal/session_record.h"
#include "signal/storage.h"

// Port of libsignal-node src/session_cipher.js (Double Ratchet, message v3).
namespace wa::signal {

struct EncryptResult {
  int type;  // 1 = WhisperMessage ("msg"), 3 = PreKeyWhisperMessage ("pkmsg")
  Bytes body;
  std::optional<uint32_t> registrationId;  // of the remote session
};

class SessionCipher {
 public:
  static constexpr int kVersion = 3;

  SessionCipher(SignalStorage& storage, ProtocolAddress address)
      : storage_(storage), addr_(std::move(address)) {}

  EncryptResult encrypt(const Bytes& data);
  Bytes decryptWhisperMessage(const Bytes& data);
  Bytes decryptPreKeyWhisperMessage(const Bytes& data);
  bool hasOpenSession();
  void closeOpenSession();

  std::string toString() const { return "<SessionCipher(" + addr_.toString() + ")>"; }

 private:
  struct Decrypted {
    SessionEntry* session;
    Bytes plaintext;
  };

  std::optional<SessionRecord> getRecord() { return storage_.loadSession(addr_.toString()); }
  void storeRecord(SessionRecord& record);
  Decrypted decryptWithSessions(const Bytes& data, const std::vector<SessionEntry*>& sessions);
  Bytes doDecryptWhisperMessage(const Bytes& messageBuffer, SessionEntry* session);
  static void fillMessageKeys(Chain& chain, int64_t counter);
  static void maybeStepRatchet(SessionEntry& session, const Bytes& remoteKey,
                               int64_t previousCounter);
  static void calculateRatchet(SessionEntry& session, const Bytes& remoteKey, bool sending);

  SignalStorage& storage_;
  ProtocolAddress addr_;
};

}  // namespace wa::signal
