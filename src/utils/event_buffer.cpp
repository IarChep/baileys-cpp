#include "utils/event_buffer.h"

#include <algorithm>
#include <map>

#include "logger.h"
#include "utils/messages.h"
#include "utils/process_message.h"

namespace wa {

using google::protobuf::FieldDescriptor;

namespace {

std::string stringifyMessageKey(const WAMessageKey& k) {
  return k.remoteJid + "," + k.id + "," + (k.fromMe ? "1" : "0");
}

// Object.assign(dst, src) for protos: every field set in src replaces dst's.
// MergeFrom does that for scalars and strings; repeated and message fields
// it would append/merge, so those are cleared in dst first.
void assignSet(google::protobuf::Message& dst, const google::protobuf::Message& src) {
  std::vector<const FieldDescriptor*> fields;
  src.GetReflection()->ListFields(src, &fields);
  const auto* r = dst.GetReflection();
  for (const FieldDescriptor* f : fields)
    if (f->is_repeated() || f->cpp_type() == FieldDescriptor::CPPTYPE_MESSAGE) r->ClearField(&dst, f);
  dst.MergeFrom(src);
}

// Object.assign(message, update) for a messages.update entry
void assignUpdate(WAMessage& msg, const WAMessageUpdate& u) {
  assignSet(msg.info, u.update);
  if (u.messageDeleted) msg.info.clear_message();
}
void assignUpdate(WAMessageUpdate& pending, const WAMessageUpdate& u) {
  assignSet(pending.update, u.update);
  if (u.messageDeleted) {
    pending.messageDeleted = true;
    pending.update.clear_message();
  } else if (u.update.has_message()) {
    pending.messageDeleted = false;
  }
}

// Object.assign(contact, trimUndefined(update))
void assignContact(Contact& dst, const Contact& src) {
  if (!src.id.empty()) dst.id = src.id;
  for (auto [d, s] : {std::pair{&dst.lid, &src.lid},
                      {&dst.phoneNumber, &src.phoneNumber},
                      {&dst.name, &src.name},
                      {&dst.notify, &src.notify},
                      {&dst.username, &src.username},
                      {&dst.verifiedName, &src.verifiedName},
                      {&dst.imgUrl, &src.imgUrl},
                      {&dst.status, &src.status}})
    if (*s) *d = *s;
}

// unreadCount as JavaScript sees it: nullopt = undefined; -1 = "marked unread"
std::optional<int64_t> unread(const BufferedChat& c) {
  if (!c.chat.has_unreadcount()) return std::nullopt;
  return static_cast<int32_t>(c.chat.unreadcount());  // 0xFFFFFFFF -> -1
}
void setUnread(BufferedChat& c, std::optional<int64_t> v) {
  c.unreadCountNull = false;
  if (v) c.chat.set_unreadcount(static_cast<uint32_t>(static_cast<int32_t>(*v)));
  else c.chat.clear_unreadcount();
}

// concatChats(a, b): Object.assign with unread counters added up
BufferedChat& concatChats(BufferedChat& a, BufferedChat b) {
  const bool bHasKey = b.chat.has_unreadcount() || b.unreadCountNull;
  std::optional<int64_t> au = unread(a), bu = unread(b);
  if (b.unreadCountNull && au && *au < 0) {  // neutralize the unread counter
    au.reset();
    setUnread(a, std::nullopt);
    b.unreadCountNull = false;  // b.unreadCount = undefined (the key stays)
  }
  if (!a.unreadCountNull && au && bu && *bu >= 0) bu = std::max<int64_t>(*bu, 0) + std::max<int64_t>(*au, 0);
  const bool bNull = b.unreadCountNull;
  b.chat.clear_unreadcount();
  if (a.chat.ByteSizeLong() == 0) a.chat = std::move(b.chat);  // nothing to keep: take it whole
  else assignSet(a.chat, b.chat);
  if (bHasKey) {
    setUnread(a, bu);
    a.unreadCountNull = bNull;
  }
  return a;
}

}  // namespace

bool EventBatch::empty() const {
  return !historySet && !chatsUpsert && !chatsUpdate && !chatsDelete && !messagesUpsert && !messagesUpdate &&
         !messagesDelete && !messagesReaction && !messageReceiptUpdate && !contactsUpsert && !contactsUpdate &&
         !groupsUpdate;
}

EventBuffer::EventBuffer(EventEmitter& ev, Scheduler schedule) : ev_(ev), schedule_(std::move(schedule)) {
  ev_.setInterceptor(this);
}

EventBuffer::~EventBuffer() { ev_.setInterceptor(nullptr); }

bool EventBuffer::isBuffering() const {
  std::lock_guard<std::mutex> lk(mtx_);
  return buffering_;
}

void EventBuffer::buffer() {
  std::lock_guard<std::mutex> lk(mtx_);
  if (!buffering_) {
    log::debug("Event buffer activated");
    buffering_ = true;
    bufferCount_ = 0;
    const uint64_t gen = ++bufferGen_;
    if (schedule_)
      schedule_(kBufferTimeout, [this, gen]() {
        {
          std::lock_guard<std::mutex> lk2(mtx_);
          if (gen != bufferGen_ || !buffering_) return;
        }
        log::warn("Buffer timeout reached, auto-flushing");
        flush();
      });
  }
  ++bufferCount_;
}

void EventBuffer::endScope() {
  std::lock_guard<std::mutex> lk(mtx_);
  bufferCount_ = std::max(0, bufferCount_ - 1);
  if (bufferCount_ != 0 || flushPending_ || !schedule_) return;
  flushPending_ = true;  // only one pending flush
  const uint64_t gen = ++flushPendingGen_;
  schedule_(std::chrono::milliseconds(100), [this, gen]() {
    {
      std::lock_guard<std::mutex> lk2(mtx_);
      if (gen != flushPendingGen_) return;
      flushPending_ = false;
    }
    flush();
  });
}

bool EventBuffer::flush() {
  EventBatch batch;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    if (!buffering_) return false;
    log::debug("Flushing event buffer (" + std::to_string(bufferCount_) + " open)");
    buffering_ = false;
    bufferCount_ = 0;
    ++bufferGen_;
    flushPending_ = false;
    ++flushPendingGen_;
    if (historyCache_.size() > kMaxHistoryCacheSize) historyCache_.clear();
    // undecided conditional chat updates wait for the next buffer
    BufferedEventData next;
    data_.chatUpdates.forEach([&](const std::string& id, const BufferedEventData::PendingChatUpdate& u) {
      if (u.conditional) next.chatUpdates.set(id, u);
    });
    next.chatUpdates.forEach([&](const std::string& id, const auto&) { data_.chatUpdates.erase(id); });
    batch = consolidateLocked();
    data_ = std::move(next);
  }
  if (!batch.empty()) deliver(batch);
  return true;
}

uint64_t EventBuffer::process(std::function<void(const EventBatch&)> handler) {
  std::lock_guard<std::mutex> lk(mtx_);
  processHandlers_.emplace_back(++nextHandlerId_, std::move(handler));
  return nextHandlerId_;
}

void EventBuffer::removeProcessHandler(uint64_t id) {
  std::lock_guard<std::mutex> lk(mtx_);
  std::erase_if(processHandlers_, [id](const auto& h) { return h.first == id; });
}

void EventBuffer::deliver(const EventBatch& b) {
  // the 'event' map is re-emitted per event first, then process() handlers
  if (b.historySet) ev_.emitDirect(*b.historySet);
  if (b.chatsUpsert) ev_.emitDirect(*b.chatsUpsert);
  if (b.chatsUpdate) ev_.emitDirect(*b.chatsUpdate);
  if (b.chatsDelete) ev_.emitDirect(*b.chatsDelete);
  if (b.messagesUpsert) ev_.emitDirect(*b.messagesUpsert);
  if (b.messagesUpdate) ev_.emitDirect(*b.messagesUpdate);
  if (b.messagesDelete) ev_.emitDirect(*b.messagesDelete);
  if (b.messagesReaction) ev_.emitDirect(*b.messagesReaction);
  if (b.messageReceiptUpdate) ev_.emitDirect(*b.messageReceiptUpdate);
  if (b.contactsUpsert) ev_.emitDirect(*b.contactsUpsert);
  if (b.contactsUpdate) ev_.emitDirect(*b.contactsUpdate);
  if (b.groupsUpdate) ev_.emitDirect(*b.groupsUpdate);
  std::vector<std::function<void(const EventBatch&)>> handlers;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    for (const auto& h : processHandlers_) handlers.push_back(h.second);
  }
  for (const auto& h : handlers) h(b);
}

bool EventBuffer::intercept(std::type_index type, const void* event) { return interceptImpl(type, event, nullptr); }

bool EventBuffer::interceptOwned(std::type_index type, void* event) { return interceptImpl(type, event, event); }

bool EventBuffer::interceptImpl(std::type_index type, const void* event, void* owned) {
  EventBatch early;  // messages.upsert of another type: released first
  bool buffered = false;
  bool bufferable = false;
  bool anyProcessHandler = false;
  {
    std::lock_guard<std::mutex> lk(mtx_);
    if (type == typeid(MessagesUpsert)) {
      const auto& e = *static_cast<const MessagesUpsert*>(event);
      if (!data_.messageUpserts.empty()) {
        MessageUpsertType bufferedType;
        data_.messageUpserts.forEach([&](const std::string&, const auto& u) {
          if (bufferedType.empty()) bufferedType = u.type;
        });
        if (bufferedType != e.type) {
          log::debug("messages.upsert type mismatch, emitting buffered messages");
          MessagesUpsert up;
          up.type = bufferedType;
          for (auto& u : data_.messageUpserts.takeValues()) up.messages.push_back(std::move(u.message));
          early.messagesUpsert = std::move(up);
        }
      }
    }
    if (buffering_) buffered = appendLocked(type, event, owned);
    else {
      static const std::set<std::type_index> kBufferable = {
          typeid(MessagingHistorySet), typeid(ChatsUpsert),      typeid(ChatsUpdate),          typeid(ChatsDelete),
          typeid(ContactsUpsert),      typeid(ContactsUpdate),   typeid(MessagesUpsert),       typeid(MessagesUpdate),
          typeid(MessagesDelete),      typeid(MessagesReaction), typeid(MessageReceiptUpdate), typeid(GroupsUpdate)};
      bufferable = kBufferable.count(type) > 0;
      anyProcessHandler = !processHandlers_.empty();
    }
  }
  if (!early.empty()) deliver(early);
  if (buffered) return true;
  // without process() handlers the emitter delivers the event itself (no copy)
  if (!bufferable || !anyProcessHandler) return false;
  // not buffering: deliver now, and to process() handlers as a one-event batch
  EventBatch single;
  if (type == typeid(MessagingHistorySet)) single.historySet = *static_cast<const MessagingHistorySet*>(event);
  else if (type == typeid(ChatsUpsert)) single.chatsUpsert = *static_cast<const ChatsUpsert*>(event);
  else if (type == typeid(ChatsUpdate)) single.chatsUpdate = *static_cast<const ChatsUpdate*>(event);
  else if (type == typeid(ChatsDelete)) single.chatsDelete = *static_cast<const ChatsDelete*>(event);
  else if (type == typeid(ContactsUpsert)) single.contactsUpsert = *static_cast<const ContactsUpsert*>(event);
  else if (type == typeid(ContactsUpdate)) single.contactsUpdate = *static_cast<const ContactsUpdate*>(event);
  else if (type == typeid(MessagesUpsert)) single.messagesUpsert = *static_cast<const MessagesUpsert*>(event);
  else if (type == typeid(MessagesUpdate)) single.messagesUpdate = *static_cast<const MessagesUpdate*>(event);
  else if (type == typeid(MessagesDelete)) single.messagesDelete = *static_cast<const MessagesDelete*>(event);
  else if (type == typeid(MessagesReaction)) single.messagesReaction = *static_cast<const MessagesReaction*>(event);
  else if (type == typeid(MessageReceiptUpdate))
    single.messageReceiptUpdate = *static_cast<const MessageReceiptUpdate*>(event);
  else if (type == typeid(GroupsUpdate)) single.groupsUpdate = *static_cast<const GroupsUpdate*>(event);
  deliver(single);
  return true;
}

bool EventBuffer::appendLocked(std::type_index type, const void* event, void* owned) {
  BufferedEventData& data = data_;

  auto absorbingChatUpdate = [&](BufferedChat& existing) {
    const std::string id = existing.chat.id();
    auto* update = data.chatUpdates.find(id);
    if (!update) return;
    const std::optional<bool> matches = update->conditional ? update->conditional(data) : std::optional<bool>(true);
    if (matches == true) {
      log::debug("absorbed chat update in existing chat");
      BufferedChat merged = std::move(update->update);
      concatChats(merged, std::move(existing));
      existing = std::move(merged);
      data.chatUpdates.erase(id);
    } else if (matches == false) {
      log::debug("chat update condition fail, removing");
      data.chatUpdates.erase(id);
    }
  };
  auto eraseDelete = [&](const std::string& id) { std::erase(data.chatDeletes, id); };

  if (type == typeid(MessagingHistorySet)) {
    const auto& e = *static_cast<const MessagingHistorySet*>(event);
    auto* movable = static_cast<MessagingHistorySet*>(owned);
    auto& hs = data.historySets;
    for (size_t i = 0; i < e.chats.size(); ++i) {
      const Chat& chat = e.chats[i];
      const std::string id = chat.id();
      BufferedChat* existing = hs.chats.find(id);
      if (existing) existing->chat.set_endofhistorytransfertype(chat.endofhistorytransfertype());
      if (!existing && !historyCache_.count(id)) {
        BufferedChat taken;
        if (movable) taken.chat = std::move(movable->chats[i]);
        else taken.chat = chat;
        BufferedChat& c = hs.chats.set(id, std::move(taken));
        historyCache_.insert(id);
        if (auto it = e.lastMessageRecvTimestamps.find(id); it != e.lastMessageRecvTimestamps.end())
          hs.lastMessageRecvTimestamps[id] = it->second;
        absorbingChatUpdate(c);
      }
    }
    for (const Contact& contact : e.contacts) {
      if (Contact* existing = hs.contacts.find(contact.id)) {
        assignContact(*existing, contact);
      } else {
        const std::string historyContactId = "c:" + contact.id;
        const bool hasAnyName = contact.notify || contact.name || contact.verifiedName;
        if (!historyCache_.count(historyContactId) || hasAnyName) {
          hs.contacts.set(contact.id, contact);
          historyCache_.insert(historyContactId);
        }
      }
    }
    for (size_t i = 0; i < e.messages.size(); ++i) {
      const std::string key = stringifyMessageKey(e.messages[i].key);
      if (!hs.messages.find(key) && !historyCache_.count(key)) {
        if (movable) hs.messages.set(key, std::move(movable->messages[i]));
        else hs.messages.set(key, e.messages[i]);
        historyCache_.insert(key);
      }
    }
    hs.empty = false;
    hs.syncType = e.syncType;
    if (!e.pastParticipants.empty()) {
      // merged per group, participants de-duplicated by (jid, leave ts, reason)
      std::vector<proto::PastParticipants> merged;
      auto sigOf = [](const proto::PastParticipant& p) {
        return p.userjid() + ":" + (p.leavets() ? std::to_string(p.leavets()) : "") + ":" +
               (p.has_leavereason() ? std::to_string(static_cast<int>(p.leavereason())) : "");
      };
      auto ingest = [&](const proto::PastParticipants& entry) {
        const std::string key = entry.has_groupjid() ? entry.groupjid() : entry.SerializeAsString();
        for (auto& m : merged) {
          const std::string mk = m.has_groupjid() ? m.groupjid() : m.SerializeAsString();
          if (mk != key) continue;
          std::set<std::string> seen;
          for (const auto& p : m.pastparticipants()) seen.insert(sigOf(p));
          for (const auto& p : entry.pastparticipants())
            if (seen.insert(sigOf(p)).second) *m.add_pastparticipants() = p;
          return;
        }
        merged.push_back(entry);
      };
      if (hs.pastParticipants)
        for (const auto& entry : *hs.pastParticipants) ingest(entry);
      for (const auto& entry : e.pastParticipants) ingest(entry);
      hs.pastParticipants = std::move(merged);
    }
    hs.progress = e.progress;
    hs.chunkOrder = e.chunkOrder;
    hs.peerDataRequestSessionId = e.peerDataRequestSessionId;
    hs.isLatest = e.isLatest.value_or(false) || hs.isLatest;
    hs.lidPnMappings.insert(hs.lidPnMappings.end(), e.lidPnMappings.begin(), e.lidPnMappings.end());
    return true;
  }
  if (type == typeid(ChatsUpsert)) {
    for (const Chat& chat : static_cast<const ChatsUpsert*>(event)->chats) {
      const std::string& id = chat.id();
      BufferedChat* upsert = data.chatUpserts.find(id);
      if (!id.empty() && !upsert) upsert = data.historySets.chats.find(id);
      if (upsert) concatChats(*upsert, BufferedChat{chat, false});
      else upsert = &data.chatUpserts.set(id, BufferedChat{chat, false});
      absorbingChatUpdate(*upsert);
      eraseDelete(id);
    }
    return true;
  }
  if (type == typeid(ChatsUpdate)) {
    const auto& e = *static_cast<const ChatsUpdate*>(event);
    for (size_t i = 0; i < e.updates.size(); ++i) {
      const Chat& chat = e.updates[i];
      const ChatUpdateExtras extras = i < e.extras.size() ? e.extras[i] : ChatUpdateExtras{};
      const std::string& id = chat.id();
      BufferedChat update{chat, extras.unreadCountNull};
      const std::optional<bool> matches = extras.conditional ? extras.conditional(data) : std::optional<bool>(true);
      if (matches == true) {
        BufferedChat* upsert = data.historySets.chats.find(id);
        if (!upsert) upsert = data.chatUpserts.find(id);
        if (upsert) {
          concatChats(*upsert, std::move(update));
        } else if (BufferedEventData::PendingChatUpdate* pending = data.chatUpdates.find(id)) {
          // a pending update keeps its own condition (Object.assign leaves it)
          concatChats(pending->update, std::move(update));
        } else {
          BufferedChat base;
          concatChats(base, std::move(update));
          data.chatUpdates.set(id, {std::move(base), nullptr});
        }
      } else if (!matches) {
        data.chatUpdates.set(id, {std::move(update), extras.conditional});  // condition yet to be fulfilled
      }
      eraseDelete(id);
    }
    return true;
  }
  if (type == typeid(ChatsDelete)) {
    for (const std::string& id : static_cast<const ChatsDelete*>(event)->ids) {
      if (std::find(data.chatDeletes.begin(), data.chatDeletes.end(), id) == data.chatDeletes.end())
        data.chatDeletes.push_back(id);
      data.chatUpdates.erase(id);
      data.chatUpserts.erase(id);
      data.historySets.chats.erase(id);
    }
    return true;
  }
  if (type == typeid(ContactsUpsert)) {
    for (const Contact& contact : static_cast<const ContactsUpsert*>(event)->contacts) {
      Contact* upsert = data.contactUpserts.find(contact.id);
      if (!upsert) upsert = data.historySets.contacts.find(contact.id);
      if (upsert) assignContact(*upsert, contact);
      else data.contactUpserts.set(contact.id, contact);
      // Baileys folds a pending update into a temporary and drops it
      data.contactUpdates.erase(contact.id);
    }
    return true;
  }
  if (type == typeid(ContactsUpdate)) {
    for (const Contact& update : static_cast<const ContactsUpdate*>(event)->updates) {
      Contact* upsert = data.historySets.contacts.find(update.id);
      if (!upsert) upsert = data.contactUpserts.find(update.id);
      if (upsert) {
        assignContact(*upsert, update);
      } else {
        if (Contact* pending = data.contactUpdates.find(update.id)) {
          assignContact(*pending, update);
        } else {
          Contact merged;
          assignContact(merged, update);
          data.contactUpdates.set(update.id, std::move(merged));
        }
      }
    }
    return true;
  }
  if (type == typeid(MessagesUpsert)) {
    const auto& e = *static_cast<const MessagesUpsert*>(event);
    auto* movable = static_cast<MessagesUpsert*>(owned);
    for (size_t i = 0; i < e.messages.size(); ++i) {
      WAMessage message;
      if (movable) message = std::move(movable->messages[i]);
      else message = e.messages[i];
      const std::string key = stringifyMessageKey(message.key);
      const WAMessage* existing = nullptr;
      if (auto* u = data.messageUpserts.find(key)) existing = &u->message;
      if (!existing) existing = data.historySets.messages.find(key);
      if (existing) {
        if (existing->info.has_messagetimestamp()) message.info.set_messagetimestamp(existing->info.messagetimestamp());
        else message.info.clear_messagetimestamp();
      }
      if (auto* pending = data.messageUpdates.find(key)) {
        log::debug("absorbed prior message update in message upsert");
        assignUpdate(message, *pending);
        data.messageUpdates.erase(key);
      }
      if (data.historySets.messages.find(key)) {
        data.historySets.messages.set(key, std::move(message));
      } else {
        const auto* prior = data.messageUpserts.find(key);
        const MessageUpsertType t = e.type == "notify" || (prior && prior->type == "notify") ? "notify" : e.type;
        data.messageUpserts.set(key, {std::move(message), t});
      }
    }
    return true;
  }
  if (type == typeid(MessagesUpdate)) {
    for (const WAMessageUpdate& u : static_cast<const MessagesUpdate*>(event)->updates) {
      const std::string key = stringifyMessageKey(u.key);
      WAMessage* existing = data.historySets.messages.find(key);
      if (!existing)
        if (auto* up = data.messageUpserts.find(key)) existing = &up->message;
      if (existing) {
        assignUpdate(*existing, u);
        // received + read by us: the chat counter was incremented, undo it
        if (u.update.has_status() && u.update.status() == proto::WebMessageInfo_Status_READ && !u.key.fromMe) {
          const std::string chatId = existing->key.remoteJid;
          BufferedChat* chat = nullptr;
          if (auto* pc = data.chatUpdates.find(chatId)) chat = &pc->update;
          if (!chat) chat = data.chatUpserts.find(chatId);
          const auto count = chat ? unread(*chat) : std::nullopt;
          if (chat && !chat->unreadCountNull && count && *count > 0 && utils::isRealMessage(*existing) &&
              utils::shouldIncrementChatUnread(*existing)) {
            log::debug("decrementing chat counter");
            setUnread(*chat, *count - 1 == 0 ? std::nullopt : std::optional<int64_t>(*count - 1));
          }
        }
      } else {
        if (WAMessageUpdate* pending = data.messageUpdates.find(key)) {
          assignUpdate(*pending, u);
        } else {
          WAMessageUpdate fresh{u.key, {}, false};
          assignUpdate(fresh, u);
          data.messageUpdates.set(key, std::move(fresh));
        }
      }
    }
    return true;
  }
  if (type == typeid(MessagesDelete)) {
    const auto& e = *static_cast<const MessagesDelete*>(event);
    if (e.all) return false;  // not buffered (Baileys drops it: "TODO: add support")
    for (const WAMessageKey& k : e.keys) {
      const std::string key = stringifyMessageKey(k);
      if (!data.messageDeletes.find(key)) data.messageDeletes.set(key, k);
      data.messageUpserts.erase(key);
      data.messageUpdates.erase(key);
    }
    return true;
  }
  if (type == typeid(MessagesReaction)) {
    for (const MessageReaction& r : static_cast<const MessagesReaction*>(event)->reactions) {
      const std::string key = stringifyMessageKey(r.key);
      if (auto* existing = data.messageUpserts.find(key)) {
        utils::updateMessageWithReaction(existing->message.info, r.reaction);
      } else {
        auto* entry = data.messageReactions.find(key);
        if (!entry) entry = &data.messageReactions.set(key, {r.key, {}});
        utils::updateMessageWithReaction(entry->info, r.reaction);
      }
    }
    return true;
  }
  if (type == typeid(MessageReceiptUpdate)) {
    for (const MessageUserReceiptUpdate& r : static_cast<const MessageReceiptUpdate*>(event)->updates) {
      const std::string key = stringifyMessageKey(r.key);
      if (auto* existing = data.messageUpserts.find(key)) {
        utils::updateMessageWithReceipt(existing->message.info, r.receipt);
      } else {
        auto* entry = data.messageReceipts.find(key);
        if (!entry) entry = &data.messageReceipts.set(key, {r.key, {}});
        utils::updateMessageWithReceipt(entry->info, r.receipt);
      }
    }
    return true;
  }
  if (type == typeid(GroupsUpdate)) {
    for (const GroupMetadata& g : static_cast<const GroupsUpdate*>(event)->updates)
      if (!data.groupUpdates.find(g.id)) data.groupUpdates.set(g.id, g);  // later ones are dropped, as in Baileys
    return true;
  }
  return false;
}

// Moves everything out of data_ (flush() replaces it right after).
EventBatch EventBuffer::consolidateLocked() {
  EventBatch b;
  BufferedEventData& data = data_;
  if (!data.historySets.empty) {
    MessagingHistorySet h;
    for (auto& c : data.historySets.chats.takeValues()) h.chats.push_back(std::move(c.chat));
    h.messages = data.historySets.messages.takeValues();
    h.contacts = data.historySets.contacts.takeValues();
    if (data.historySets.pastParticipants) h.pastParticipants = std::move(*data.historySets.pastParticipants);
    h.syncType = data.historySets.syncType;
    h.progress = data.historySets.progress;
    h.isLatest = data.historySets.isLatest;
    h.chunkOrder = data.historySets.chunkOrder;
    h.peerDataRequestSessionId = std::move(data.historySets.peerDataRequestSessionId);
    h.lidPnMappings = std::move(data.historySets.lidPnMappings);
    h.lastMessageRecvTimestamps = std::move(data.historySets.lastMessageRecvTimestamps);
    b.historySet = std::move(h);
  }
  if (!data.chatUpserts.empty()) {
    ChatsUpsert u;
    for (auto& c : data.chatUpserts.takeValues()) u.chats.push_back(std::move(c.chat));
    b.chatsUpsert = std::move(u);
  }
  if (!data.chatUpdates.empty()) {
    ChatsUpdate u;
    bool anyExtras = false;
    for (auto& p : data.chatUpdates.takeValues()) {
      anyExtras = anyExtras || p.update.unreadCountNull || p.conditional;
      u.extras.push_back({p.update.unreadCountNull, std::move(p.conditional)});
      u.updates.push_back(std::move(p.update.chat));
    }
    if (!anyExtras) u.extras.clear();
    b.chatsUpdate = std::move(u);
  }
  if (!data.chatDeletes.empty()) b.chatsDelete = ChatsDelete{std::move(data.chatDeletes)};
  if (!data.messageUpserts.empty()) {
    MessagesUpsert u;
    for (auto& m : data.messageUpserts.takeValues()) {
      if (u.messages.empty()) u.type = m.type;
      u.messages.push_back(std::move(m.message));
    }
    b.messagesUpsert = std::move(u);
  }
  if (!data.messageUpdates.empty()) b.messagesUpdate = MessagesUpdate{data.messageUpdates.takeValues()};
  if (!data.messageDeletes.empty())
    b.messagesDelete = MessagesDelete{data.messageDeletes.takeValues(), std::nullopt, false};
  MessagesReaction reactions;
  data.messageReactions.forEach([&](const std::string&, const BufferedEventData::KeyedInfo& k) {
    for (const auto& r : k.info.reactions()) reactions.reactions.push_back({k.key, r});
  });
  if (!reactions.reactions.empty()) b.messagesReaction = std::move(reactions);
  MessageReceiptUpdate receipts;
  data.messageReceipts.forEach([&](const std::string&, const BufferedEventData::KeyedInfo& k) {
    for (const auto& r : k.info.userreceipt()) receipts.updates.push_back({k.key, r});
  });
  if (!receipts.updates.empty()) b.messageReceiptUpdate = std::move(receipts);
  if (!data.contactUpserts.empty()) b.contactsUpsert = ContactsUpsert{data.contactUpserts.takeValues()};
  if (!data.contactUpdates.empty()) b.contactsUpdate = ContactsUpdate{data.contactUpdates.takeValues()};
  if (!data.groupUpdates.empty()) b.groupsUpdate = GroupsUpdate{data.groupUpdates.takeValues()};
  return b;
}

}  // namespace wa
