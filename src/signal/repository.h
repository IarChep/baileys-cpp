#pragma once
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "auth/creds.h"
#include "auth/keys.h"
#include "binary/node.h"
#include "signal/group/group_cipher.h"
#include "signal/lid_mapping.h"
#include "signal/session_builder.h"

// Port of Baileys/src/Signal/libsignal.ts (makeLibSignalRepository): the
// socket-facing Signal API keyed by JIDs. Sessions live in the key store under
// the LID address whenever a PN->LID mapping is known.
namespace wa::signal {

// jidToSignalProtocolAddress: "<user>[_<domainType>].<device>"; an error 400 for a JID
// that names no Signal address.
[[nodiscard]] Result<ProtocolAddress> jidToSignalProtocolAddress(const std::string& jid);
[[nodiscard]] Result<SenderKeyName> jidToSignalSenderKeyName(const std::string& group, const std::string& user);

// Methods are virtual: Config::makeSignalRepository may return a subclass
// that wraps or replaces them (Baileys' makeSignalRepository).
class SignalRepository {
 public:
  // The current creds; a shared snapshot, since it is read on every message.
  using CredsProvider = std::function<std::shared_ptr<const auth::AuthCreds>()>;

  SignalRepository(CredsProvider creds, auth::TransactionalKeyStore& keys, LIDMappingStore::PnToLidFn pnToLid = {});
  // With a provider that returns the creds by value (copied on every use).
  SignalRepository(std::function<auth::AuthCreds()> creds, auth::TransactionalKeyStore& keys,
                   LIDMappingStore::PnToLidFn pnToLid = {});
  virtual ~SignalRepository();

  // Failures are WaError values tagged "signal" / "signal.*" (signal/errors.h).
  // type: "pkmsg" | "msg"
  [[nodiscard]] virtual Result<Bytes> decryptMessage(const std::string& jid, const std::string& type,
                                                     const Bytes& ciphertext);
  struct Encrypted {
    std::string type;  // "pkmsg" | "msg"
    Bytes ciphertext;
  };
  [[nodiscard]] virtual Result<Encrypted> encryptMessage(const std::string& jid, const Bytes& data);

  struct GroupEncrypted {
    Bytes ciphertext;
    Bytes senderKeyDistributionMessage;
  };
  [[nodiscard]] virtual Result<GroupEncrypted> encryptGroupMessage(const std::string& group, const std::string& meId,
                                                                   const Bytes& data);
  [[nodiscard]] virtual Result<Bytes> decryptGroupMessage(const std::string& group, const std::string& authorJid,
                                                          const Bytes& msg);
  virtual Result<void> processSenderKeyDistributionMessage(const std::string& groupId,
                                                                         const std::string& authorJid,
                                                                         const Bytes& skdmBytes);
  [[nodiscard]] virtual Result<Bytes> getSenderKeyDistributionMessage(const std::string& group,
                                                                      const std::string& meId);
  [[nodiscard]] virtual Result<bool> hasSenderKey(const std::string& group, const std::string& meId);  // false: malformed JID

  // Starts an outgoing session from a fetched pre-key bundle.
  virtual Result<void> injectE2ESession(const std::string& jid, const PreKeyBundle& session);

  struct SessionInfo {
    Bytes baseKey;
    uint32_t registrationId;
  };
  [[nodiscard]] virtual Result<std::optional<SessionInfo>> getSessionInfo(const std::string& jid);  // nullopt: none, or a malformed JID
  struct Validation {
    bool exists;
    std::string reason;
  };
  virtual Validation validateSession(const std::string& jid);  // a key store failure: {false, "validation error"}
  virtual Result<void> deleteSession(const std::vector<std::string>& jids);  // skips malformed JIDs
  struct Migration {
    int migrated = 0, skipped = 0, total = 0;
  };
  // Moves a PN user's device sessions to its LID address (unreadable records are skipped).
  [[nodiscard]] virtual Result<Migration> migrateSession(const std::string& fromJid, const std::string& toJid);

  [[nodiscard]] Result<std::string> jidToSignalAddress(const std::string& jid) {
    return jidToSignalProtocolAddress(jid).transform(&ProtocolAddress::toString);
  }
  virtual LIDMappingStore& lidMapping() { return lidMapping_; }
  virtual void close();

 private:
  class Storage;
  Result<std::pair<SenderKeyName, SenderKeyDistributionMessage>> ensureSenderKeyAndCreateSkdm(
      const std::string& group, const std::string& meId);

  CredsProvider creds_;
  auth::TransactionalKeyStore& keys_;
  LIDMappingStore lidMapping_;
  std::unique_ptr<Storage> storage_;
  std::mutex migratedMtx_;
  std::set<std::string> migratedSessionCache_;  // "<pnUser>.<device>"
};

// Utils/signal.ts: <iq><list><user jid=..>(registration identity skey key)</user>..</list></iq>
// from an encrypt/get key query -> injectE2ESession for each user; stops at the first error.
Result<void> parseAndInjectE2ESessions(const binary::BinaryNode& node, SignalRepository& repository);
// extractE2ESessionFromRetryReceipt: the <keys> bundle a retry receipt carries.
std::optional<PreKeyBundle> extractE2ESessionFromRetryReceipt(const binary::BinaryNode& receipt);

}  // namespace wa::signal
