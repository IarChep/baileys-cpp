#pragma once
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "common.h"
#include "crypto/curve.h"
#include "utils/cache.h"

// Port of Baileys' key storage (Types/Auth.ts SignalKeyStore,
// Utils/auth-utils.ts addTransactionCapability, use-multi-file-auth-state.ts).
//
// Values are JSON text in exactly the shape Baileys stores them (BufferJSON for
// buffers), so an auth folder written by Baileys' useMultiFileAuthState can be
// used here and vice versa.
namespace wa::auth {

// SignalDataTypeMap keys.
namespace KeyType {
inline constexpr const char* PreKey = "pre-key";                     // {private, public}
inline constexpr const char* Session = "session";                    // SessionRecord JSON
inline constexpr const char* SenderKey = "sender-key";               // Buffer(JSON of SenderKeyRecord)
inline constexpr const char* SenderKeyMemory = "sender-key-memory";  // {jid: bool}
inline constexpr const char* AppStateSyncKey = "app-state-sync-key";
inline constexpr const char* AppStateSyncVersion = "app-state-sync-version";
inline constexpr const char* LidMapping = "lid-mapping";  // "string"
inline constexpr const char* DeviceList = "device-list";  // ["0","12"]
inline constexpr const char* TcToken = "tctoken";
inline constexpr const char* IdentityKey = "identity-key";  // Buffer
}  // namespace KeyType

using KeyValues = std::map<std::string, std::string>;  // id -> JSON text (missing ids absent)
// type -> id -> JSON text; nullopt deletes the entry.
using KeyDataSet = std::map<std::string, std::map<std::string, std::optional<std::string>>>;

class SignalKeyStore {
 public:
  virtual ~SignalKeyStore() = default;
  virtual KeyValues get(const std::string& type, const std::vector<std::string>& ids) = 0;
  virtual void set(const KeyDataSet& data) = 0;
  virtual void clear() {}

  // Single-value conveniences.
  std::optional<std::string> getOne(const std::string& type, const std::string& id);
  void setOne(const std::string& type, const std::string& id, std::optional<std::string> value);
};

class MemoryKeyStore : public SignalKeyStore {
 public:
  KeyValues get(const std::string& type, const std::vector<std::string>& ids) override;
  void set(const KeyDataSet& data) override;
  void clear() override;

 private:
  std::mutex mtx_;
  std::map<std::string, std::map<std::string, std::string>> data_;
};

struct FileKeyStoreOptions {
  // fsync each file before it replaces the old one, so a key written (and
  // the message it belongs to acked) survives a power cut. Off, the OS writes
  // it back within seconds, as with Baileys; the rename stays atomic. A sync
  // is ~0.5 ms on an SSD and several ms on SD cards/eMMC, once per message.
  bool fsync = true;
};

// useMultiFileAuthState's key half: one file per key, "<type>-<id>.json" with
// '/' -> "__" and ':' -> "-". Files are written atomically with mode 0600.
class FileKeyStore : public SignalKeyStore {
 public:
  explicit FileKeyStore(std::filesystem::path folder, FileKeyStoreOptions opts = {});
  KeyValues get(const std::string& type, const std::vector<std::string>& ids) override;
  void set(const KeyDataSet& data) override;
  static std::string fixFileName(const std::string& file);

 private:
  std::filesystem::path folder_;
  FileKeyStoreOptions opts_;
  std::mutex mtx_;
};

// makeCacheableSignalKeyStore: an in-memory cache (5 min TTL, like Baileys'
// DEFAULT_CACHE_TTLS.SIGNAL_STORE) in front of a slower store (files, a DB).
// Reads fill the cache; writes go to both. Deletions are cached too.
class CacheableKeyStore : public SignalKeyStore {
 public:
  explicit CacheableKeyStore(std::shared_ptr<SignalKeyStore> inner,
                             std::chrono::milliseconds ttl = std::chrono::minutes(5));
  KeyValues get(const std::string& type, const std::vector<std::string>& ids) override;
  void set(const KeyDataSet& data) override;
  void clear() override;

 private:
  std::shared_ptr<SignalKeyStore> inner_;
  utils::TtlCache<std::string, std::optional<std::string>> cache_;  // "type.id" -> value (nullopt = deleted)
  std::mutex mtx_;                                                  // cacheMutex
};

// addTransactionCapability: inside transaction(work, key) reads are cached and
// writes are buffered, then committed once when `work` returns (retried on
// failure); nothing is committed when it throws or returns an error Result.
// Transactions with the same key are serialized; nested calls on the same
// thread join the outer transaction.
class TransactionalKeyStore : public SignalKeyStore {
 public:
  explicit TransactionalKeyStore(std::shared_ptr<SignalKeyStore> inner, int maxCommitRetries = 10,
                                 int delayBetweenTriesMs = 3000);
  ~TransactionalKeyStore() override;
  TransactionalKeyStore(const TransactionalKeyStore&) = delete;
  TransactionalKeyStore& operator=(const TransactionalKeyStore&) = delete;

  KeyValues get(const std::string& type, const std::vector<std::string>& ids) override;
  void set(const KeyDataSet& data) override;
  void clear() override { inner_->clear(); }
  bool isInTransaction() const;

  template <class F>
  auto transaction(F&& work, const std::string& key) -> decltype(work()) {
    if (isInTransaction()) return work();
    auto mutex = txMutex(key);
    std::lock_guard<std::mutex> lk(*mutex);
    Scope scope(*this);
    if constexpr (std::is_void_v<decltype(work())>) {
      work();
      commit(scope.ctx().mutations);
    } else {
      auto result = work();
      if constexpr (requires { result.error(); }) {
        if (!result) return result;
      }
      commit(scope.ctx().mutations);
      return result;
    }
  }

 private:
  struct Context {
    KeyDataSet cache;      // values seen/written in this transaction (nullopt = deleted)
    KeyDataSet mutations;  // pending writes
  };
  // RAII installation of this thread's context for this store.
  class Scope {
   public:
    explicit Scope(TransactionalKeyStore& s);
    ~Scope();
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;
    Context& ctx() { return ctx_; }

   private:
    TransactionalKeyStore& store_;
    Context ctx_;
    const void* prevOwner_;
    void* prevContext_;
  };

  Context* current() const;
  std::shared_ptr<std::mutex> txMutex(const std::string& key);
  void commit(const KeyDataSet& mutations);

  std::shared_ptr<SignalKeyStore> inner_;
  int maxCommitRetries_, delayBetweenTriesMs_;
  std::mutex mapMtx_;
  std::map<std::string, std::weak_ptr<std::mutex>> txMutexes_;
  std::mutex writeMtx_;  // serializes direct (non-transaction) writes
};

// ---- value codecs (Baileys JSON shapes) ----
std::string encodeKeyPair(const crypto::KeyPair& kp);  // {"private":Buffer,"public":Buffer}
crypto::KeyPair decodeKeyPair(std::string_view text);
std::string encodeBuffer(const Bytes& b);  // {"type":"Buffer","data":"<b64>"}
Bytes decodeBuffer(std::string_view text);
std::string encodeString(std::string_view s);  // JSON string literal
std::string decodeString(std::string_view text);
std::string encodeStringArray(const std::vector<std::string>& v);
std::vector<std::string> decodeStringArray(std::string_view text);

// Atomic write-and-rename with the given mode (default owner-only).
void writeFileAtomic(const std::filesystem::path& path, std::string_view data, unsigned mode = 0600, bool sync = true);
std::optional<std::string> readFile(const std::filesystem::path& path);

}  // namespace wa::auth
