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
#include "wa_error.h"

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

// Implemented by the app for its own storage. A store that cannot read or write
// returns an error (it reaches the operation that needed the key); a missing key
// is simply absent from get()'s result.
class SignalKeyStore {
 public:
  virtual ~SignalKeyStore() = default;
  [[nodiscard]] virtual Result<KeyValues> get(const std::string& type, const std::vector<std::string>& ids) = 0;
  virtual Result<void> set(const KeyDataSet& data) = 0;
  virtual Result<void> clear() { return {}; }

  // Single-value conveniences.
  [[nodiscard]] Result<std::optional<std::string>> getOne(const std::string& type, const std::string& id);
  Result<void> setOne(const std::string& type, const std::string& id, std::optional<std::string> value);
};

class MemoryKeyStore : public SignalKeyStore {
 public:
  Result<KeyValues> get(const std::string& type, const std::vector<std::string>& ids) override;
  Result<void> set(const KeyDataSet& data) override;
  Result<void> clear() override;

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
// Unreadable files read as missing (Baileys); failed writes are errors 500 "io".
class FileKeyStore : public SignalKeyStore {
 public:
  // Creates the folder; an error when it cannot.
  [[nodiscard]] static Result<std::shared_ptr<FileKeyStore>> open(std::filesystem::path folder,
                                                                  FileKeyStoreOptions opts = {});
  Result<KeyValues> get(const std::string& type, const std::vector<std::string>& ids) override;
  Result<void> set(const KeyDataSet& data) override;
  static std::string fixFileName(const std::string& file);

 private:
  FileKeyStore(std::filesystem::path folder, FileKeyStoreOptions opts) : folder_(std::move(folder)), opts_(opts) {}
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
  Result<KeyValues> get(const std::string& type, const std::vector<std::string>& ids) override;
  Result<void> set(const KeyDataSet& data) override;
  Result<void> clear() override;

 private:
  std::shared_ptr<SignalKeyStore> inner_;
  utils::TtlCache<std::string, std::optional<std::string>> cache_;  // "type.id" -> value (nullopt = deleted)
  std::mutex mtx_;                                                  // cacheMutex
};

// T, or Result<T> when T is not a Result already (void -> Result<void>).
template <class T>
struct AsResult {
  using type = Result<T>;
};
template <class T>
struct AsResult<std::expected<T, WaError>> {
  using type = Result<T>;
};
template <>
struct AsResult<VoidResult> {
  using type = VoidResult;
};

// addTransactionCapability: inside transaction(work, key) reads are cached and
// writes are buffered, then committed once when `work` returns (retried on
// failure); nothing is committed when it throws or returns an error Result.
// transaction() returns work's result as a Result, failing with the commit's
// error when the writes could not be stored. Transactions with the same key are
// serialized; nested calls on the same thread join the outer transaction.
class TransactionalKeyStore : public SignalKeyStore {
 public:
  explicit TransactionalKeyStore(std::shared_ptr<SignalKeyStore> inner, int maxCommitRetries = 10,
                                 int delayBetweenTriesMs = 3000);
  ~TransactionalKeyStore() override;
  TransactionalKeyStore(const TransactionalKeyStore&) = delete;
  TransactionalKeyStore& operator=(const TransactionalKeyStore&) = delete;

  Result<KeyValues> get(const std::string& type, const std::vector<std::string>& ids) override;
  Result<void> set(const KeyDataSet& data) override;
  Result<void> clear() override { return inner_->clear(); }
  bool isInTransaction() const;

  template <class F, class R = typename AsResult<std::invoke_result_t<F&>>::type>
  [[nodiscard]] R transaction(F&& work, const std::string& key) {
    std::shared_ptr<std::mutex> mutex;  // outlives the lock below
    std::optional<std::lock_guard<std::mutex>> lk;
    std::optional<Scope> scope;
    if (!isInTransaction()) {
      mutex = txMutex(key);
      lk.emplace(*mutex);
      scope.emplace(*this);
    }
    R result = [&]() -> R {
      if constexpr (std::is_void_v<std::invoke_result_t<F&>>) {
        work();
        return {};
      } else {
        return work();
      }
    }();
    if (!result || !scope) return result;  // nested: the outer transaction commits
    WA_TRY_VOID(commit(scope->ctx().mutations));
    return result;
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
  Result<void> commit(const KeyDataSet& mutations);

  std::shared_ptr<SignalKeyStore> inner_;
  int maxCommitRetries_, delayBetweenTriesMs_;
  std::mutex mapMtx_;
  std::map<std::string, std::weak_ptr<std::mutex>> txMutexes_;
  std::mutex writeMtx_;  // serializes direct (non-transaction) writes
};

// ---- value codecs (Baileys JSON shapes); decoding malformed text is an error 400 ----
std::string encodeKeyPair(const crypto::KeyPair& kp);  // {"private":Buffer,"public":Buffer}
[[nodiscard]] Result<crypto::KeyPair> decodeKeyPair(std::string_view text);
std::string encodeBuffer(const Bytes& b);  // {"type":"Buffer","data":"<b64>"}
[[nodiscard]] Result<Bytes> decodeBuffer(std::string_view text);
std::string encodeString(std::string_view s);  // JSON string literal
[[nodiscard]] Result<std::string> decodeString(std::string_view text);
std::string encodeStringArray(const std::vector<std::string>& v);
[[nodiscard]] Result<std::vector<std::string>> decodeStringArray(std::string_view text);

// Atomic write-and-rename with the given mode (default owner-only); an error 500
// "io" when the file cannot be written.
Result<void> writeFileAtomic(const std::filesystem::path& path, std::string_view data,
                                           unsigned mode = 0600, bool sync = true);
std::optional<std::string> readFile(const std::filesystem::path& path);  // nullopt: missing or unreadable

}  // namespace wa::auth
