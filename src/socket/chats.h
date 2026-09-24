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

 protected:
  // History sync download/processing (chats layer, M4); unset until then.
  std::function<void(const proto::Message_HistorySyncNotification&, const WAMessage&)> processHistorySync_;

 private:
  std::mutex privacyMtx_;
  std::optional<std::map<std::string, std::string>> privacySettings_;
  utils::PlaceholderResendCache placeholderResendCache_;
};

}  // namespace wa::socket
