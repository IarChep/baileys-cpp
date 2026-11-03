#pragma once
#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "json.h"
#include "signal/signal_crypto.h"

// Port of libsignal-node src/session_record.js. serialize()/deserialize() use
// the exact JSON shape libsignal-node writes (what Baileys persists under the
// `session` key), so records move freely between Baileys and baileys-cpp.
namespace wa::signal {

enum class ChainType : int { Sending = 1, Receiving = 2 };
enum class BaseKeyType : int { Ours = 1, Theirs = 2 };

// A JS object keyed by base64 strings iterates in insertion order; session
// selection depends on that order, so keep it. Element addresses are stable
// across inserts (node-based storage).
template <class T>
class InsertionOrderedMap {
 public:
  T* find(const std::string& key) {
    auto it = items_.find(key);
    return it == items_.end() ? nullptr : &it->second;
  }
  const T* find(const std::string& key) const {
    auto it = items_.find(key);
    return it == items_.end() ? nullptr : &it->second;
  }
  bool contains(const std::string& key) const { return items_.count(key) != 0; }
  // Like `obj[key] = value`: an existing key keeps its position.
  T& set(const std::string& key, T value) {
    auto it = items_.find(key);
    if (it != items_.end()) return it->second = std::move(value);
    order_.push_back(key);
    return items_.emplace(key, std::move(value)).first->second;
  }
  bool erase(const std::string& key) {
    if (!items_.erase(key)) return false;
    order_.erase(std::find(order_.begin(), order_.end(), key));
    return true;
  }
  void clear() {
    items_.clear();
    order_.clear();
  }
  size_t size() const { return order_.size(); }
  const std::vector<std::string>& keys() const { return order_; }

 private:
  std::vector<std::string> order_;
  std::unordered_map<std::string, T> items_;
};

struct ChainKey {
  int64_t counter = -1;
  std::optional<Bytes> key;  // unset once the chain is closed
};

struct Chain {
  ChainKey chainKey;
  ChainType chainType = ChainType::Sending;
  std::map<int64_t, Bytes> messageKeys;  // integer keys iterate ascending, as in JS
};

struct CurrentRatchet {
  KeyPair ephemeralKeyPair;
  Bytes lastRemoteEphemeralKey;
  int64_t previousCounter = 0;
  Bytes rootKey;
};

struct IndexInfo {
  Bytes baseKey;
  BaseKeyType baseKeyType = BaseKeyType::Ours;
  int64_t closed = -1;  // -1 = open, else ms timestamp it was closed
  int64_t used = 0;
  int64_t created = 0;
  Bytes remoteIdentityKey;
};

struct PendingPreKey {
  uint32_t signedKeyId = 0;
  Bytes baseKey;
  std::optional<uint32_t> preKeyId;
};

class SessionEntry {
 public:
  std::optional<uint32_t> registrationId;
  CurrentRatchet currentRatchet;
  IndexInfo indexInfo;
  std::optional<PendingPreKey> pendingPreKey;

  void addChain(const Bytes& key, Chain value);  // throws on overwrite
  Chain* getChain(const Bytes& key);
  void deleteChain(const Bytes& key);  // throws if missing
  const InsertionOrderedMap<Chain>& chains() const { return chains_; }

  yyjson_mut_val* serialize(json::Writer& w) const;
  [[nodiscard]] static Result<SessionEntry> deserialize(yyjson_val* data);

 private:
  InsertionOrderedMap<Chain> chains_;  // base64(33-byte ratchet key) -> chain
};

class SessionRecord {
 public:
  static constexpr size_t kClosedSessionsMax = 40;
  static constexpr const char* kSessionRecordVersion = "v1";

  static SessionEntry createEntry() { return SessionEntry(); }
  // JSON text in libsignal-node's SessionRecord.serialize() shape.
  // Malformed text is an error 400.
  [[nodiscard]] static Result<SessionRecord> deserialize(std::string_view text);
  std::string serialize() const;
  [[nodiscard]] static Result<SessionRecord> deserialize(yyjson_val* data);
  yyjson_mut_val* serialize(json::Writer& w) const;

  bool haveOpenSession();
  // nullptr when absent; an error if the session under `key` was created with OUR base key.
  [[nodiscard]] Result<SessionEntry*> getSession(const Bytes& key);
  SessionEntry* getOpenSession();
  void setSession(SessionEntry session);
  std::vector<SessionEntry*> getSessions();  // most recently used first
  void closeSession(SessionEntry& session);
  void openSession(SessionEntry& session);
  static bool isClosed(const SessionEntry& session) { return session.indexInfo.closed != -1; }
  void removeOldSessions();
  void deleteAllSessions() { sessions_.clear(); }
  size_t size() const { return sessions_.size(); }

 private:
  InsertionOrderedMap<SessionEntry> sessions_;  // base64(baseKey) -> entry
};

int64_t nowMs();  // Date.now()

}  // namespace wa::signal
