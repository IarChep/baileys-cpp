#pragma once
#include <chrono>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "events.h"
#include "types/events.h"

// Port of Baileys/src/Utils/event-buffer.ts: while buffering, the bufferable
// events are merged (a chat's updates folded into its upsert, a message's
// updates/reactions/receipts into the message, ...) and released together by
// flush(). Attach with EventEmitter::setInterceptor (WASocket does).
namespace wa {

// A map iterated in insertion order (JavaScript object semantics).
template <class V>
class InsertionMap {
 public:
  V* find(const std::string& k) {
    auto it = map_.find(k);
    return it == map_.end() ? nullptr : &it->second;
  }
  const V* find(const std::string& k) const {
    auto it = map_.find(k);
    return it == map_.end() ? nullptr : &it->second;
  }
  V& set(const std::string& k, V v) {  // an existing key keeps its position
    auto it = map_.find(k);
    if (it != map_.end()) return it->second = std::move(v);
    order_.push_back(k);
    return map_.emplace(k, std::move(v)).first->second;
  }
  void erase(const std::string& k) {
    if (!map_.erase(k)) return;
    order_.erase(std::find(order_.begin(), order_.end(), k));
  }
  bool empty() const { return order_.empty(); }
  size_t size() const { return order_.size(); }
  template <class F>
  void forEach(F&& f) const {
    for (const auto& k : order_) f(k, map_.at(k));
  }
  std::vector<V> values() const {
    std::vector<V> out;
    out.reserve(order_.size());
    for (const auto& k : order_) out.push_back(map_.at(k));
    return out;
  }
  // Moves the values out (in order) and empties the map.
  std::vector<V> takeValues() {
    std::vector<V> out;
    out.reserve(order_.size());
    for (const auto& k : order_) out.push_back(std::move(map_.at(k)));
    clear();
    return out;
  }
  template <class F>
  void forEachMutable(F&& f) {
    for (const auto& k : order_) f(k, map_.at(k));
  }
  void clear() {
    order_.clear();
    map_.clear();
  }

 private:
  std::vector<std::string> order_;
  std::unordered_map<std::string, V> map_;
};

// A chat (or chat update) plus "unreadCount: null".
struct BufferedChat {
  Chat chat;
  bool unreadCountNull = false;
};

// BufferedEventData
struct BufferedEventData {
  struct HistorySets {
    InsertionMap<BufferedChat> chats;
    InsertionMap<WAMessage> messages;
    InsertionMap<Contact> contacts;
    bool isLatest = false;
    bool empty = true;
    std::optional<int> syncType;
    std::optional<uint32_t> progress;
    std::optional<uint32_t> chunkOrder;
    std::optional<std::string> peerDataRequestSessionId;
    std::optional<std::vector<proto::PastParticipants>> pastParticipants;
    std::vector<std::pair<std::string, std::string>> lidPnMappings;
    std::map<std::string, int64_t> lastMessageRecvTimestamps;
  } historySets;
  InsertionMap<BufferedChat> chatUpserts;
  struct PendingChatUpdate {
    BufferedChat update;
    std::function<std::optional<bool>(const BufferedEventData&)> conditional;
  };
  InsertionMap<PendingChatUpdate> chatUpdates;
  std::vector<std::string> chatDeletes;  // an ordered set
  InsertionMap<Contact> contactUpserts;
  InsertionMap<Contact> contactUpdates;
  struct MessageUpsert {
    WAMessage message;
    MessageUpsertType type;
  };
  InsertionMap<MessageUpsert> messageUpserts;
  InsertionMap<WAMessageUpdate> messageUpdates;
  struct KeyedInfo {  // {key, reactions} / {key, userReceipt}
    WAMessageKey key;
    proto::WebMessageInfo info;
  };
  InsertionMap<KeyedInfo> messageReactions;
  InsertionMap<WAMessageKey> messageDeletes;
  InsertionMap<KeyedInfo> messageReceipts;
  InsertionMap<GroupMetadata> groupUpdates;
};

// The consolidated events of one flush (Baileys' BaileysEventData map).
struct EventBatch {
  std::optional<MessagingHistorySet> historySet;
  std::optional<ChatsUpsert> chatsUpsert;
  std::optional<ChatsUpdate> chatsUpdate;
  std::optional<ChatsDelete> chatsDelete;
  std::optional<MessagesUpsert> messagesUpsert;
  std::optional<MessagesUpdate> messagesUpdate;
  std::optional<MessagesDelete> messagesDelete;
  std::optional<MessagesReaction> messagesReaction;
  std::optional<MessageReceiptUpdate> messageReceiptUpdate;
  std::optional<ContactsUpsert> contactsUpsert;
  std::optional<ContactsUpdate> contactsUpdate;
  std::optional<GroupsUpdate> groupsUpdate;
  bool empty() const;
};

class EventBuffer : public EventEmitter::Interceptor {
 public:
  // Runs `task` after `delay` (on the socket's worker).
  using Scheduler = std::function<void(std::chrono::milliseconds delay, std::function<void()> task)>;
  EventBuffer(EventEmitter& ev, Scheduler schedule);
  ~EventBuffer() override;
  EventBuffer(const EventBuffer&) = delete;
  EventBuffer& operator=(const EventBuffer&) = delete;

  bool intercept(std::type_index type, const void* event) override;
  bool interceptOwned(std::type_index type, void* event) override;
  void buffer() override;
  bool flush() override;
  bool isBuffering() const override;

  // createBufferedFunction: buffers while alive; when the last one ends the
  // buffer is flushed 100 ms later.
  class Scope {
   public:
    explicit Scope(EventBuffer* b) : b_(b) {
      if (b_) b_->buffer();
    }
    ~Scope() {
      if (b_) b_->endScope();
    }
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;

   private:
    EventBuffer* b_;
  };

  // ev.process: `handler` gets every batch of bufferable events (after the
  // individual listeners). Returns an id for removeProcessHandler.
  uint64_t process(std::function<void(const EventBatch&)> handler);
  void removeProcessHandler(uint64_t id);

  static constexpr auto kBufferTimeout = std::chrono::milliseconds(30'000);
  static constexpr size_t kMaxHistoryCacheSize = 10'000;

 private:
  friend class Scope;
  void endScope();
  void deliver(const EventBatch& batch);
  // false: not bufferable. `owned` is `event` when it may be moved from, else null.
  bool appendLocked(std::type_index type, const void* event, void* owned);
  bool interceptImpl(std::type_index type, const void* event, void* owned);
  EventBatch consolidateLocked();

  EventEmitter& ev_;
  Scheduler schedule_;
  mutable std::mutex mtx_;
  BufferedEventData data_;
  std::set<std::string> historyCache_;
  bool buffering_ = false;
  int bufferCount_ = 0;
  uint64_t bufferGen_ = 0;     // invalidates the pending auto-flush timeout
  bool flushPending_ = false;  // flushPendingTimeout
  uint64_t flushPendingGen_ = 0;
  std::vector<std::pair<uint64_t, std::function<void(const EventBatch&)>>> processHandlers_;
  uint64_t nextHandlerId_ = 0;
};

}  // namespace wa
