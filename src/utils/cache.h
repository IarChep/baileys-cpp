#pragma once
#include <chrono>
#include <functional>
#include <list>
#include <mutex>
#include <optional>
#include <unordered_map>

// Stand-in for the caches Baileys uses (@cacheable/node-cache, lru-cache):
// entries expire after `ttl`; with `max` > 0 the least recently used entry is
// evicted when full. Thread-safe. Expired entries are dropped lazily.
namespace wa::utils {

template <class K, class V>
class TtlCache {
 public:
  using Clock = std::chrono::steady_clock;
  // Called (under the cache lock) for entries evicted by `max` or expiry.
  using DisposeFn = std::function<void(const K&, const V&)>;

  explicit TtlCache(std::chrono::milliseconds ttl, size_t max = 0, bool updateAgeOnGet = false,
                    DisposeFn onDispose = {})
      : ttl_(ttl), max_(max), updateAgeOnGet_(updateAgeOnGet), onDispose_(std::move(onDispose)) {}

  std::optional<V> get(const K& key) {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = map_.find(key);
    if (it == map_.end()) return std::nullopt;
    if (expired(it->second)) {
      dispose(it);
      return std::nullopt;
    }
    order_.splice(order_.begin(), order_, it->second.lru);
    if (updateAgeOnGet_) it->second.expires = Clock::now() + ttl_;
    return it->second.value;
  }

  bool has(const K& key) { return get(key).has_value(); }

  void set(const K& key, V value) {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = map_.find(key);
    if (it != map_.end()) {
      it->second.value = std::move(value);
      it->second.expires = Clock::now() + ttl_;
      order_.splice(order_.begin(), order_, it->second.lru);
      return;
    }
    order_.push_front(key);
    map_.emplace(key, Entry{std::move(value), Clock::now() + ttl_, order_.begin()});
    purgeLocked();
  }

  // Removes without calling the dispose callback (lru-cache `delete` semantics
  // differ, but no caller relies on it).
  void del(const K& key) {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = map_.find(key);
    if (it == map_.end()) return;
    order_.erase(it->second.lru);
    map_.erase(it);
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mtx_);
    map_.clear();
    order_.clear();
  }

  size_t size() {
    std::lock_guard<std::mutex> lk(mtx_);
    return map_.size();
  }

 private:
  struct Entry {
    V value;
    Clock::time_point expires;
    typename std::list<K>::iterator lru;
  };
  using Iter = typename std::unordered_map<K, Entry>::iterator;

  bool expired(const Entry& e) const { return ttl_.count() > 0 && Clock::now() >= e.expires; }

  void dispose(Iter it) {
    if (onDispose_) onDispose_(it->first, it->second.value);
    order_.erase(it->second.lru);
    map_.erase(it);
  }

  void purgeLocked() {
    // expired entries from the LRU tail first, then the size bound
    while (!order_.empty()) {
      auto it = map_.find(order_.back());
      if (expired(it->second) || (max_ && map_.size() > max_)) dispose(it);
      else break;
    }
  }

  std::mutex mtx_;
  std::chrono::milliseconds ttl_;
  size_t max_;
  bool updateAgeOnGet_;
  DisposeFn onDispose_;
  std::unordered_map<K, Entry> map_;
  std::list<K> order_;  // front = most recently used
};

}  // namespace wa::utils
