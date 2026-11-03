#include "auth/keys.h"

#ifdef _WIN32
#include <windows.h>
// after windows.h
#include <sddl.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <fstream>
#include <sstream>
#include <thread>

#include "json.h"

namespace wa::auth {

namespace {
std::unexpected<WaError> ioError(const std::string& message) { return fail(message, 500, "io"); }
}  // namespace

// ------------------------------------------------------------ SignalKeyStore

Result<std::optional<std::string>> SignalKeyStore::getOne(const std::string& type, const std::string& id) {
  WA_TRY(v, get(type, {id}));
  auto it = v.find(id);
  if (it == v.end()) return std::nullopt;
  return std::move(it->second);
}

Result<void> SignalKeyStore::setOne(const std::string& type, const std::string& id, std::optional<std::string> value) {
  KeyDataSet d;
  d[type][id] = std::move(value);
  return set(d);
}

// ------------------------------------------------------------ MemoryKeyStore

// ---------------------------------------------------------------- CacheableKeyStore

CacheableKeyStore::CacheableKeyStore(std::shared_ptr<SignalKeyStore> inner, std::chrono::milliseconds ttl)
    : inner_(std::move(inner)), cache_(ttl) {}

Result<KeyValues> CacheableKeyStore::get(const std::string& type, const std::vector<std::string>& ids) {
  std::lock_guard<std::mutex> lk(mtx_);
  KeyValues data;
  std::vector<std::string> toFetch;
  for (const auto& id : ids) {
    if (auto cached = cache_.get(type + "." + id)) {
      if (*cached) data[id] = **cached;  // a cached deletion stays missing
    } else {
      toFetch.push_back(id);
    }
  }
  if (!toFetch.empty()) {
    WA_TRY(fetched, inner_->get(type, toFetch));
    for (const auto& id : toFetch) {
      auto it = fetched.find(id);
      if (it == fetched.end()) continue;
      data[id] = it->second;
      cache_.set(type + "." + id, it->second);
    }
  }
  return data;
}

Result<void> CacheableKeyStore::set(const KeyDataSet& data) {
  std::lock_guard<std::mutex> lk(mtx_);
  WA_TRY_VOID(inner_->set(data));  // cached only once stored
  for (const auto& [type, entries] : data)
    for (const auto& [id, value] : entries) cache_.set(type + "." + id, value);
  return {};
}

Result<void> CacheableKeyStore::clear() {
  cache_.clear();
  return inner_->clear();
}

Result<KeyValues> MemoryKeyStore::get(const std::string& type, const std::vector<std::string>& ids) {
  std::lock_guard<std::mutex> lk(mtx_);
  KeyValues out;
  auto t = data_.find(type);
  if (t == data_.end()) return out;
  for (const auto& id : ids) {
    auto it = t->second.find(id);
    if (it != t->second.end()) out[id] = it->second;
  }
  return out;
}

Result<void> MemoryKeyStore::set(const KeyDataSet& data) {
  std::lock_guard<std::mutex> lk(mtx_);
  for (const auto& [type, entries] : data)
    for (const auto& [id, value] : entries) {
      if (value) data_[type][id] = *value;
      else data_[type].erase(id);
    }
  return {};
}

Result<void> MemoryKeyStore::clear() {
  std::lock_guard<std::mutex> lk(mtx_);
  data_.clear();
  return {};
}

// ------------------------------------------------------------- file helpers

#ifdef _WIN32
// Win32 file calls on the wide path: a narrow path would go through the ANSI
// code page. MoveFileExW replaces the target (rename() does not on Windows) and,
// with WRITE_THROUGH, returns once the rename is on disk (keeping the
// temporary file's DACL). An owner-only `mode` (no group/other bits, as 0600)
// becomes a protected DACL instead of the folder's inherited one: the file's
// owner, SYSTEM, and app containers (an AppContainer process needs that ACE
// on top of the owner's to open its own files; other users still fail the
// owner check). Other modes inherit the folder's ACL.
namespace {
std::string shown(const std::filesystem::path& p) {
  const std::u8string u = p.u8string();
  return std::string(u.begin(), u.end());
}

struct OwnerOnly {
  PSECURITY_DESCRIPTOR sd = nullptr;
  SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
  OwnerOnly() {
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;AC)",
                                                                SDDL_REVISION_1, &sd, nullptr))
      throw std::runtime_error("cannot build the key files' security descriptor");
    sa.lpSecurityDescriptor = sd;
  }
  ~OwnerOnly() { ::LocalFree(sd); }
  OwnerOnly(const OwnerOnly&) = delete;
  OwnerOnly& operator=(const OwnerOnly&) = delete;
};
}  // namespace

Result<void> writeFileAtomic(const std::filesystem::path& path, std::string_view data, unsigned mode, bool sync) {
  std::filesystem::path tmp = path;
  tmp += L".tmp";
  std::optional<OwnerOnly> acl;
  if ((mode & 077) == 0) acl.emplace();
  ::DeleteFileW(tmp.c_str());  // a leftover would keep its DACL: CreateFileW ignores `sa` for an existing file
  const HANDLE h = ::CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, acl ? &acl->sa : nullptr, CREATE_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) return ioError("failed to open " + shown(tmp));
  size_t off = 0;
  while (off < data.size()) {
    DWORD n = 0;
    const DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - off, 1u << 30));
    if (!::WriteFile(h, data.data() + off, chunk, &n, nullptr)) {
      ::CloseHandle(h);
      ::DeleteFileW(tmp.c_str());
      return ioError("failed to write " + shown(tmp));
    }
    off += n;
  }
  const bool flushed = !sync || ::FlushFileBuffers(h);
  if (!::CloseHandle(h) || !flushed) {
    ::DeleteFileW(tmp.c_str());
    return ioError("failed to flush " + shown(tmp));
  }
  if (!::MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    ::DeleteFileW(tmp.c_str());
    return ioError("failed to replace " + shown(path));
  }
  return {};
}

std::optional<std::string> readFile(const std::filesystem::path& path) {
  const HANDLE h = ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) return std::nullopt;
  std::string out;
  LARGE_INTEGER size{};
  if (::GetFileSizeEx(h, &size) && size.QuadPart > 0) out.reserve(static_cast<size_t>(size.QuadPart));
  char buf[16 * 1024];
  for (;;) {
    DWORD n = 0;
    if (!::ReadFile(h, buf, sizeof buf, &n, nullptr)) {
      ::CloseHandle(h);
      return std::nullopt;
    }
    if (n == 0) break;
    out.append(buf, n);
  }
  ::CloseHandle(h);
  return out;
}
#else
Result<void> writeFileAtomic(const std::filesystem::path& path, std::string_view data, unsigned mode, bool sync) {
  // Created with `mode` from the start (keys are secrets) and renamed into
  // place, so a crash never leaves a truncated file behind.
  const std::string tmp = path.string() + ".tmp";
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
  if (fd < 0) return ioError("failed to open " + tmp);
  ::fchmod(fd, mode);  // O_CREAT's mode does not apply to a pre-existing file
  size_t off = 0;
  while (off < data.size()) {
    ssize_t n = ::write(fd, data.data() + off, data.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      ::unlink(tmp.c_str());
      return ioError("failed to write " + tmp);
    }
    off += static_cast<size_t>(n);
  }
  if ((sync && ::fsync(fd) != 0) || ::close(fd) != 0) {
    ::unlink(tmp.c_str());
    return ioError("failed to flush " + tmp);
  }
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    ::unlink(tmp.c_str());
    return ioError("failed to replace " + path.string());
  }
  return {};
}

std::optional<std::string> readFile(const std::filesystem::path& path) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return std::nullopt;
  std::string out;
  struct stat st {};
  if (::fstat(fd, &st) == 0 && st.st_size > 0) out.reserve(static_cast<size_t>(st.st_size));
  char buf[16 * 1024];
  for (;;) {
    const ssize_t n = ::read(fd, buf, sizeof buf);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) {
      ::close(fd);
      return std::nullopt;
    }
    if (n == 0) break;
    out.append(buf, static_cast<size_t>(n));
  }
  ::close(fd);
  return out;
}
#endif

// ------------------------------------------------------------- FileKeyStore

Result<std::shared_ptr<FileKeyStore>> FileKeyStore::open(std::filesystem::path folder, FileKeyStoreOptions opts) {
  std::error_code ec;
  std::filesystem::create_directories(folder, ec);
  if (!std::filesystem::is_directory(folder))
    return ioError("found something that is not a directory at " + folder.string() +
                   (ec ? " (" + ec.message() + ")" : ""));
  return std::shared_ptr<FileKeyStore>(new FileKeyStore(std::move(folder), opts));
}

std::string FileKeyStore::fixFileName(const std::string& file) {
  std::string out;
  for (char c : file) {
    if (c == '/') out += "__";
    else if (c == ':') out += '-';
    else out += c;
  }
  return out;
}

Result<KeyValues> FileKeyStore::get(const std::string& type, const std::vector<std::string>& ids) {
  std::lock_guard<std::mutex> lk(mtx_);
  KeyValues out;
  for (const auto& id : ids) {
    auto text = readFile(folder_ / fixFileName(type + "-" + id + ".json"));
    // Baileys treats unreadable/corrupt files as missing (readData -> null).
    if (text && !text->empty() && *text != "null") out[id] = std::move(*text);
  }
  return out;
}

Result<void> FileKeyStore::set(const KeyDataSet& data) {
  std::lock_guard<std::mutex> lk(mtx_);
  for (const auto& [type, entries] : data)
    for (const auto& [id, value] : entries) {
      const auto path = folder_ / fixFileName(type + "-" + id + ".json");
      if (value) {
        WA_TRY_VOID(writeFileAtomic(path, *value, 0600, opts_.fsync));
      } else if (std::error_code ec; !std::filesystem::remove(path, ec) && ec) {
        return ioError("failed to remove " + path.string() + ": " + ec.message());
      }
    }
  return {};
}

// ---------------------------------------------------- TransactionalKeyStore

namespace {
// Per-thread active transaction, tagged with the store it belongs to.
thread_local const void* tlsOwner = nullptr;
thread_local void* tlsContext = nullptr;
}  // namespace

TransactionalKeyStore::TransactionalKeyStore(std::shared_ptr<SignalKeyStore> inner, int maxCommitRetries,
                                             int delayBetweenTriesMs)
    : inner_(std::move(inner)), maxCommitRetries_(maxCommitRetries), delayBetweenTriesMs_(delayBetweenTriesMs) {}

TransactionalKeyStore::~TransactionalKeyStore() = default;

TransactionalKeyStore::Scope::Scope(TransactionalKeyStore& s)
    : store_(s), prevOwner_(tlsOwner), prevContext_(tlsContext) {
  tlsOwner = &store_;
  tlsContext = &ctx_;
}

TransactionalKeyStore::Scope::~Scope() {
  tlsOwner = prevOwner_;
  tlsContext = prevContext_;
}

TransactionalKeyStore::Context* TransactionalKeyStore::current() const {
  return tlsOwner == this ? static_cast<Context*>(tlsContext) : nullptr;
}

bool TransactionalKeyStore::isInTransaction() const { return current() != nullptr; }

std::shared_ptr<std::mutex> TransactionalKeyStore::txMutex(const std::string& key) {
  std::lock_guard<std::mutex> lk(mapMtx_);
  if (auto m = txMutexes_[key].lock()) return m;
  auto m = std::make_shared<std::mutex>();
  txMutexes_[key] = m;
  return m;
}

Result<KeyValues> TransactionalKeyStore::get(const std::string& type, const std::vector<std::string>& ids) {
  Context* ctx = current();
  if (!ctx) return inner_->get(type, ids);
  auto& cached = ctx->cache[type];
  std::vector<std::string> missing;
  for (const auto& id : ids)
    if (!cached.count(id)) missing.push_back(id);
  if (!missing.empty()) {
    WA_TRY(fetched, inner_->get(type, missing));
    for (const auto& id : missing) {
      auto it = fetched.find(id);
      cached[id] = it == fetched.end() ? std::nullopt : std::optional<std::string>(it->second);
    }
  }
  KeyValues out;
  for (const auto& id : ids)
    if (const auto& v = cached[id]) out[id] = *v;
  return out;
}

Result<void> TransactionalKeyStore::set(const KeyDataSet& data) {
  Context* ctx = current();
  if (!ctx) {
    std::lock_guard<std::mutex> lk(writeMtx_);
    return inner_->set(data);
  }
  for (const auto& [type, entries] : data)
    for (const auto& [id, value] : entries) {
      ctx->cache[type][id] = value;
      ctx->mutations[type][id] = value;
    }
  return {};
}

Result<void> TransactionalKeyStore::commit(const KeyDataSet& mutations) {
  if (mutations.empty()) return {};
  for (int attempt = 0;; ++attempt) {
    Result<void> r;
    {
      std::lock_guard<std::mutex> lk(writeMtx_);
      r = inner_->set(mutations);
    }
    if (r || attempt + 1 >= maxCommitRetries_) return r;
    std::this_thread::sleep_for(std::chrono::milliseconds(delayBetweenTriesMs_));
  }
}

// ------------------------------------------------------------------ codecs

std::string encodeKeyPair(const crypto::KeyPair& kp) {
  json::Writer w;
  yyjson_mut_val* o = w.object();
  w.set(o, "private", w.buffer(kp.priv));
  w.set(o, "public", w.buffer(kp.pub));
  return w.write(o);
}

Result<crypto::KeyPair> decodeKeyPair(std::string_view text) {
  WA_TRY(d, json::Doc::parse(text));
  WA_TRY(priv, json::require(d.root(), "private").and_then(json::getBuffer));
  WA_TRY(pub, json::require(d.root(), "public").and_then(json::getBuffer));
  return crypto::KeyPair{std::move(priv), std::move(pub)};
}

std::string encodeBuffer(const Bytes& b) {
  json::Writer w;
  return w.write(w.buffer(b));
}

Result<Bytes> decodeBuffer(std::string_view text) {
  WA_TRY(d, json::Doc::parse(text));
  return json::getBuffer(d.root());
}

std::string encodeString(std::string_view s) {
  json::Writer w;
  return w.write(w.str(s));
}

Result<std::string> decodeString(std::string_view text) {
  WA_TRY(d, json::Doc::parse(text));
  return json::getString(d.root());
}

std::string encodeStringArray(const std::vector<std::string>& v) {
  json::Writer w;
  yyjson_mut_val* a = w.array();
  for (const auto& s : v) w.push(a, w.str(s));
  return w.write(a);
}

Result<std::vector<std::string>> decodeStringArray(std::string_view text) {
  WA_TRY(d, json::Doc::parse(text));
  std::vector<std::string> out;
  WA_TRY_VOID(json::forEachElement(d.root(), [&](yyjson_val* e) -> Result<void> {
    if (yyjson_is_str(e)) {
      WA_TRY(s, json::getString(e));
      out.push_back(std::move(s));
    } else {
      WA_TRY(n, json::getInt(e));
      out.push_back(std::to_string(n));
    }
    return {};
  }));
  return out;
}

}  // namespace wa::auth
