#pragma once
#include <map>
#include <mutex>
#include <optional>
#include <string>

#include "socket/socket.h"
#include "types/events.h"
#include "utils/process_message.h"

namespace wa::socket {

// Socket/chats.ts (makeChatsSocket). This layer owns message upserts and
// their processing (process-message.ts), presence and privacy settings.
class ChatsSocket : public WASocket {
 public:
  ChatsSocket(auth::Config cfg, auth::AuthState& auth);
  ~ChatsSocket() override;

  // Emits messages.upsert, updates contacts / our push name, then runs
  // processMessage (protocol messages, reactions, group stubs, ...).
  void upsertMessage(const WAMessage& msg, const MessageUpsertType& type);

  // 'available' | 'unavailable' | 'composing' | 'recording' | 'paused'
  void sendPresenceUpdate(const std::string& type, const std::string& toJid = "");

  // category -> value, e.g. readreceipts -> all
  std::map<std::string, std::string> fetchPrivacySettings(bool force = false);

  utils::PlaceholderResendCache& placeholderResendCache() { return placeholderResendCache_; }

  // AB props from fetchProps (M4); Baileys' defaults until then.
  struct ServerProps {
    bool privacyTokenOn1to1 = true;         // 10518: attach tctoken to 1:1 messages
    bool profilePicPrivacyToken = true;     // 9666
    bool lidTrustedTokenIssueToLid = false;  // 14303: issue tctokens to the LID
  };
  ServerProps serverProps() const {
    std::lock_guard<std::mutex> lk(privacyMtx_);
    return serverProps_;
  }

 protected:
  // History sync download/processing (chats layer, M4); unset until then.
  std::function<void(const proto::Message_HistorySyncNotification&, const WAMessage&)> processHistorySync_;

 private:
  mutable std::mutex privacyMtx_;
  ServerProps serverProps_;
  std::optional<std::map<std::string, std::string>> privacySettings_;
  utils::PlaceholderResendCache placeholderResendCache_;
};

}  // namespace wa::socket
