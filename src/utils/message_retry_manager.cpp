#include "utils/message_retry_manager.h"

#include "common.h"
#include "logger.h"
#include "utils/generics.h"

namespace wa::utils {

using namespace std::chrono;

MessageRetryManager::MessageRetryManager(int maxMsgRetryCount, Scheduler scheduler)
    : maxMsgRetryCount_(maxMsgRetryCount),
      scheduler_(std::move(scheduler)),
      recentMessages_(minutes(5), kRecentMessagesSize, false,
                      [this](const std::string& key, const RecentMessage&) {
                        // dispose: drop the id index entry (called under the cache lock only)
                        const auto sep = key.rfind('\0');
                        if (sep == std::string::npos) return;
                        std::lock_guard<std::mutex> lk(mtx_);
                        messageKeyIndex_.erase(key.substr(sep + 1));
                      }),
      sessionRecreateHistory_(duration_cast<milliseconds>(kRecreateSessionTimeout * 2)),
      retryCounters_(minutes(15), 0, /*updateAgeOnGet=*/true),
      baseKeys_(minutes(15), 1024) {}

MessageRetryManager::~MessageRetryManager() { clear(); }

void MessageRetryManager::addRecentMessage(const std::string& to, const std::string& id,
                                           const proto::Message& message) {
  const std::string key = keyToString(to, id);
  recentMessages_.set(key, RecentMessage{message, unixTimestampMs()});
  std::lock_guard<std::mutex> lk(mtx_);
  messageKeyIndex_[id] = key;
}

std::optional<MessageRetryManager::RecentMessage> MessageRetryManager::getRecentMessage(const std::string& to,
                                                                                        const std::string& id) {
  return recentMessages_.get(keyToString(to, id));
}

MessageRetryManager::RecreateDecision MessageRetryManager::shouldRecreateSession(const std::string& jid,
                                                                                 bool hasSession,
                                                                                 std::optional<RetryReason> errorCode) {
  const int64_t now = unixTimestampMs();
  auto record = [&]() {
    sessionRecreateHistory_.set(jid, now);
    std::lock_guard<std::mutex> lk(mtx_);
    stats_.sessionRecreations++;
  };
  if (!hasSession) {
    record();
    return {"we don't have a Signal session with them", true};
  }
  if (isMacError(errorCode)) {
    record();
    log::warn("MAC error detected for " + jid + ", forcing immediate session recreation");
    return {"MAC error (code " + std::to_string(static_cast<int>(*errorCode)) + "), immediate session recreation",
            true};
  }
  const auto prev = sessionRecreateHistory_.get(jid);
  if (!prev || now - *prev > duration_cast<milliseconds>(kRecreateSessionTimeout).count()) {
    record();
    return {"retry count > 1 and over an hour since last recreation", true};
  }
  return {"", false};
}

std::optional<RetryReason> MessageRetryManager::parseRetryErrorCode(const std::string& errorAttr) const {
  if (errorAttr.empty()) return std::nullopt;
  const auto parsed = parseInt(errorAttr);
  if (!parsed || *parsed > INT32_MAX || *parsed < INT32_MIN) return std::nullopt;
  const int code = static_cast<int>(*parsed);
  if (code >= 0 && code <= static_cast<int>(RetryReason::StatusRevokeDelay)) return static_cast<RetryReason>(code);
  return RetryReason::UnknownError;
}

bool MessageRetryManager::isMacError(std::optional<RetryReason> c) const {
  return c && (*c == RetryReason::SignalErrorInvalidMessage || *c == RetryReason::SignalErrorBadMac);
}

int MessageRetryManager::incrementRetryCount(const std::string& id) {
  const int n = retryCounters_.get(id).value_or(0) + 1;
  retryCounters_.set(id, n);
  std::lock_guard<std::mutex> lk(mtx_);
  stats_.totalRetries++;
  return n;
}

int MessageRetryManager::getRetryCount(const std::string& id) { return retryCounters_.get(id).value_or(0); }

bool MessageRetryManager::hasExceededMaxRetries(const std::string& id) {
  return getRetryCount(id) >= maxMsgRetryCount_;
}

void MessageRetryManager::markRetrySuccess(const std::string& id) {
  {
    std::lock_guard<std::mutex> lk(mtx_);
    stats_.successfulRetries++;
  }
  retryCounters_.del(id);
  cancelPendingPhoneRequest(id);
  removeRecentMessage(id);
}

void MessageRetryManager::markRetryFailed(const std::string& id) {
  {
    std::lock_guard<std::mutex> lk(mtx_);
    stats_.failedRetries++;
  }
  retryCounters_.del(id);
  cancelPendingPhoneRequest(id);
  removeRecentMessage(id);
}

void MessageRetryManager::schedulePhoneRequest(const std::string& id, std::function<void()> callback,
                                               milliseconds delay) {
  cancelPendingPhoneRequest(id);
  if (!scheduler_.schedule) return;
  const uint64_t timer = scheduler_.schedule(delay, [this, id, callback = std::move(callback)]() {
    {
      std::lock_guard<std::mutex> lk(mtx_);
      pendingPhoneRequests_.erase(id);
      stats_.phoneRequests++;
    }
    callback();
  });
  std::lock_guard<std::mutex> lk(mtx_);
  pendingPhoneRequests_[id] = timer;
  log::debug("Scheduled phone request for message " + id);
}

void MessageRetryManager::cancelPendingPhoneRequest(const std::string& id) {
  uint64_t timer = 0;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = pendingPhoneRequests_.find(id);
    if (it == pendingPhoneRequests_.end()) return;
    timer = it->second;
    pendingPhoneRequests_.erase(it);
  }
  if (scheduler_.cancel) scheduler_.cancel(timer);
}

void MessageRetryManager::saveBaseKey(const std::string& addr, const std::string& msgId, const Bytes& baseKey) {
  baseKeys_.set(addr + ":" + msgId, baseKey);
}

bool MessageRetryManager::hasSameBaseKey(const std::string& addr, const std::string& msgId, const Bytes& baseKey) {
  auto stored = baseKeys_.get(addr + ":" + msgId);
  return stored && *stored == baseKey;
}

void MessageRetryManager::deleteBaseKey(const std::string& addr, const std::string& msgId) {
  baseKeys_.del(addr + ":" + msgId);
}

void MessageRetryManager::removeRecentMessage(const std::string& id) {
  std::string key;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = messageKeyIndex_.find(id);
    if (it == messageKeyIndex_.end()) return;
    key = it->second;
    messageKeyIndex_.erase(it);
  }
  recentMessages_.del(key);
}

void MessageRetryManager::clear() {
  recentMessages_.clear();
  sessionRecreateHistory_.clear();
  retryCounters_.clear();
  baseKeys_.clear();
  std::map<std::string, uint64_t> pending;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    messageKeyIndex_.clear();
    pending.swap(pendingPhoneRequests_);
    stats_ = {};
  }
  if (scheduler_.cancel)
    for (auto& [id, timer] : pending) scheduler_.cancel(timer);
}

RetryStatistics MessageRetryManager::statistics() {
  std::lock_guard<std::mutex> lk(mtx_);
  return stats_;
}

}  // namespace wa::utils
