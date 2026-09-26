#pragma once
#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <type_traits>
#include <typeindex>
#include <vector>

#include "common.h"

// Typed event emitter: the C++ counterpart of Baileys' `sock.ev`.
//   auto id = sock.ev.on<ConnectionUpdate>([](const ConnectionUpdate& u) { ... });
//   sock.ev.off(id);
// Listeners run synchronously on the socket's worker thread, in registration
// order. They may call socket methods (including ones that wait for a server
// response) and may register/unregister listeners.
//
// off(id) returns only once the listener is no longer running and will not
// run again, so whatever it captured by reference may go away right after
// (e.g. a waiting function's locals). Called from inside that same listener
// it just disables it.
namespace wa {

class EventEmitter {
 public:
  using ListenerId = uint64_t;

  template <class E>
  ListenerId on(std::function<void(const E&)> fn) {
    std::lock_guard<std::mutex> lk(mtx_);
    const ListenerId id = ++nextId_;
    listeners_.push_back(std::make_shared<Listener>(
        id, std::type_index(typeid(E)), [fn = std::move(fn)](const void* e) { fn(*static_cast<const E*>(e)); }));
    return id;
  }

  void off(ListenerId id) {
    std::shared_ptr<Listener> removed;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      auto it = std::find_if(listeners_.begin(), listeners_.end(), [id](const auto& l) { return l->id == id; });
      if (it == listeners_.end()) return;
      removed = std::move(*it);
      listeners_.erase(it);
    }
    // An emit may have picked it up already: wait for calls on other
    // threads to finish (not for this thread's own, which is up the stack).
    std::unique_lock<std::mutex> lk(removed->m);
    removed->active = false;
    const auto self = std::this_thread::get_id();
    removed->cv.wait(lk, [&] {
      return std::all_of(removed->runners.begin(), removed->runners.end(), [&](auto t) { return t == self; });
    });
  }

  // Event buffering (utils/event_buffer.h): the buffer sees every emit first
  // and keeps the bufferable ones while it is active.
  class Interceptor {
   public:
    virtual ~Interceptor() = default;
    // true = taken (buffered); false = emit now
    virtual bool intercept(std::type_index type, const void* event) = 0;
    // The same for a temporary: `event` may be moved from when it is taken.
    virtual bool interceptOwned(std::type_index type, void* event) { return intercept(type, event); }
    virtual void buffer() = 0;
    virtual bool flush() = 0;
    virtual bool isBuffering() const = 0;
  };
  void setInterceptor(Interceptor* i) {
    std::lock_guard<std::mutex> lk(mtx_);
    interceptor_ = i;
  }
  // Baileys ev.buffer() / ev.flush() / ev.isBuffering() (no-ops without a buffer).
  void buffer() {
    if (Interceptor* i = interceptor()) i->buffer();
  }
  bool flush() {
    Interceptor* i = interceptor();
    return i && i->flush();
  }
  bool isBuffering() const {
    Interceptor* i = interceptor();
    return i && i->isBuffering();
  }

  template <class E>
  void emit(const E& e) const {
    if (Interceptor* i = interceptor(); i && i->intercept(std::type_index(typeid(E)), &e)) return;
    emitDirect(e);
  }
  // A temporary (or std::move'd) event: the buffer keeps it without a copy.
  template <class E>
    requires(!std::is_lvalue_reference_v<E>)
  void emit(E&& e) const {
    if (Interceptor* i = interceptor(); i && i->interceptOwned(std::type_index(typeid(E)), &e)) return;
    emitDirect(e);
  }

  // Delivers to the listeners, bypassing the buffer.
  template <class E>
  void emitDirect(const E& e) const {
    std::vector<std::shared_ptr<Listener>> targets;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      for (const auto& l : listeners_)
        if (l->type == std::type_index(typeid(E))) targets.push_back(l);
    }
    const auto self = std::this_thread::get_id();
    for (const auto& l : targets) {
      {
        std::lock_guard<std::mutex> lk(l->m);
        if (!l->active) continue;  // removed after the snapshot
        l->runners.push_back(self);
      }
      const ScopeExit done([&running = *l, self] {  // also when the listener throws
        std::lock_guard<std::mutex> lk(running.m);
        running.runners.erase(std::find(running.runners.begin(), running.runners.end(), self));
        running.cv.notify_all();
      });
      l->fn(&e);
    }
  }

 private:
  struct Listener {
    Listener(ListenerId i, std::type_index t, std::function<void(const void*)> f) : id(i), type(t), fn(std::move(f)) {}
    ListenerId id;
    std::type_index type;
    std::function<void(const void*)> fn;
    std::mutex m;  // guards active + runners
    std::condition_variable cv;
    bool active = true;
    std::vector<std::thread::id> runners;  // threads inside fn right now
  };
  Interceptor* interceptor() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return interceptor_;
  }
  mutable std::mutex mtx_;
  std::vector<std::shared_ptr<Listener>> listeners_;
  Interceptor* interceptor_ = nullptr;
  ListenerId nextId_ = 0;
};

}  // namespace wa
