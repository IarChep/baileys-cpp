#pragma once
#include <chrono>
#include <memory>
#include <optional>
#include <string>

#include "utils/cache.h"

// Types/Socket.ts CacheStore: the caches a socket keeps (retry counters,
// user devices, call offers, placeholder resends) can be replaced through
// Config, e.g. to share them between sockets or keep them in Redis.
// Implementations must be thread-safe.
namespace wa::utils {

template <class V>
class CacheStore {
 public:
  virtual ~CacheStore() = default;
  [[nodiscard]] virtual std::optional<V> get(const std::string& key) = 0;
  virtual void set(const std::string& key, const V& value) = 0;
  virtual void del(const std::string& key) = 0;
  virtual void flushAll() = 0;
  bool has(const std::string& key) { return get(key).has_value(); }
};

// The default: in memory, entries expire after `ttl` (Baileys uses
// @cacheable/node-cache with DEFAULT_CACHE_TTLS).
template <class V>
class MemoryCacheStore final : public CacheStore<V> {
 public:
  explicit MemoryCacheStore(std::chrono::milliseconds ttl, size_t max = 0) : cache_(ttl, max) {}
  std::optional<V> get(const std::string& key) override { return cache_.get(key); }
  void set(const std::string& key, const V& value) override { cache_.set(key, value); }
  void del(const std::string& key) override { cache_.del(key); }
  void flushAll() override { cache_.clear(); }

 private:
  TtlCache<std::string, V> cache_;
};

template <class V>
std::shared_ptr<CacheStore<V>> makeMemoryCacheStore(std::chrono::milliseconds ttl, size_t max = 0) {
  return std::make_shared<MemoryCacheStore<V>>(ttl, max);
}

// Defaults/index.ts DEFAULT_CACHE_TTLS
inline constexpr std::chrono::minutes kSignalStoreTtl{5};
inline constexpr std::chrono::hours kMsgRetryTtl{1};
inline constexpr std::chrono::minutes kCallOfferTtl{5};
inline constexpr std::chrono::minutes kUserDevicesTtl{5};

}  // namespace wa::utils
