#pragma once
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>

#include "WAProto.pb.h"
#include "common.h"
#include "utils/cache.h"

// Port of Baileys/src/Utils/message-retry-manager.ts.
namespace wa::utils {

enum class RetryReason : int {
  UnknownError = 0,
  SignalErrorNoSession = 1,
  SignalErrorInvalidKey = 2,
  SignalErrorInvalidKeyId = 3,
  SignalErrorInvalidMessage = 4,  // MAC verification failed
  SignalErrorInvalidSignature = 5,
  SignalErrorFutureMessage = 6,
  SignalErrorBadMac = 7,
  SignalErrorInvalidSession = 8,
  SignalErrorInvalidMsgKey = 9,
  BadBroadcastEphemeralSetting = 10,
  UnknownCompanionNoPrekey = 11,
  AdvFailure = 12,
  StatusRevokeDelay = 13,
};

struct RetryStatistics {
  uint64_t totalRetries = 0, successfulRetries = 0, failedRetries = 0, mediaRetries = 0, sessionRecreations = 0,
           phoneRequests = 0;
};

// Runs `task` after `delay` (on the socket's worker); returns an id for cancel.
struct Scheduler {
  std::function<uint64_t(std::chrono::milliseconds, std::function<void()>)> schedule;
  std::function<void(uint64_t)> cancel;
};

class MessageRetryManager {
 public:
  static constexpr size_t kRecentMessagesSize = 512;
  static constexpr auto kRecreateSessionTimeout = std::chrono::hours(1);
  static constexpr auto kPhoneRequestDelay = std::chrono::milliseconds(3000);

  struct RecentMessage {
    proto::Message message;
    int64_t timestamp;
  };
  struct RecreateDecision {
    std::string reason;
    bool recreate;
  };

  MessageRetryManager(int maxMsgRetryCount, Scheduler scheduler = {});
  ~MessageRetryManager();
  MessageRetryManager(const MessageRetryManager&) = delete;
  MessageRetryManager& operator=(const MessageRetryManager&) = delete;

  void addRecentMessage(const std::string& to, const std::string& id, const proto::Message& message);
  std::optional<RecentMessage> getRecentMessage(const std::string& to, const std::string& id);

  RecreateDecision shouldRecreateSession(const std::string& jid, bool hasSession,
                                         std::optional<RetryReason> errorCode = std::nullopt);
  std::optional<RetryReason> parseRetryErrorCode(const std::string& errorAttr) const;
  bool isMacError(std::optional<RetryReason> code) const;

  int incrementRetryCount(const std::string& messageId);
  int getRetryCount(const std::string& messageId);
  bool hasExceededMaxRetries(const std::string& messageId);
  void markRetrySuccess(const std::string& messageId);
  void markRetryFailed(const std::string& messageId);

  void schedulePhoneRequest(const std::string& messageId, std::function<void()> callback,
                            std::chrono::milliseconds delay = kPhoneRequestDelay);
  void cancelPendingPhoneRequest(const std::string& messageId);

  void saveBaseKey(const std::string& addr, const std::string& msgId, const Bytes& baseKey);
  bool hasSameBaseKey(const std::string& addr, const std::string& msgId, const Bytes& baseKey);
  void deleteBaseKey(const std::string& addr, const std::string& msgId);

  void clear();
  RetryStatistics statistics();

 private:
  void removeRecentMessage(const std::string& messageId);
  static std::string keyToString(const std::string& to, const std::string& id) { return to + '\0' + id; }

  int maxMsgRetryCount_;
  Scheduler scheduler_;
  std::mutex mtx_;  // statistics, index, pending
  std::map<std::string, std::string> messageKeyIndex_;
  TtlCache<std::string, RecentMessage> recentMessages_;
  TtlCache<std::string, int64_t> sessionRecreateHistory_;
  TtlCache<std::string, int> retryCounters_;
  TtlCache<std::string, Bytes> baseKeys_;
  std::map<std::string, uint64_t> pendingPhoneRequests_;
  RetryStatistics stats_;
};

}  // namespace wa::utils
