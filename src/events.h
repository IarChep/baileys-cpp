#pragma once
#include <cstdint>
#include <functional>
#include <mutex>
#include <typeindex>
#include <vector>

// Typed event emitter: the C++ counterpart of Baileys' `sock.ev`.
//   auto id = sock.ev.on<ConnectionUpdate>([](const ConnectionUpdate& u) { ... });
//   sock.ev.off(id);
// Listeners run synchronously on the socket's worker thread, in registration
// order. They may call socket methods (including ones that wait for a server
// response) and may register/unregister listeners.
namespace wa {

class EventEmitter {
 public:
  using ListenerId = uint64_t;

  template <class E>
  ListenerId on(std::function<void(const E&)> fn) {
    std::lock_guard<std::mutex> lk(mtx_);
    const ListenerId id = ++nextId_;
    listeners_.push_back({id, std::type_index(typeid(E)),
                          [fn = std::move(fn)](const void* e) { fn(*static_cast<const E*>(e)); }});
    return id;
  }

  void off(ListenerId id) {
    std::lock_guard<std::mutex> lk(mtx_);
    std::erase_if(listeners_, [id](const Listener& l) { return l.id == id; });
  }

  // Event buffering (utils/event_buffer.h): the buffer sees every emit first
  // and keeps the bufferable ones while it is active.
  class Interceptor {
   public:
    virtual ~Interceptor() = default;
    // true = taken (buffered); false = emit now
    virtual bool intercept(std::type_index type, const void* event) = 0;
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

  // Delivers to the listeners, bypassing the buffer.
  template <class E>
  void emitDirect(const E& e) const {
    std::vector<std::function<void(const void*)>> targets;
    {
      std::lock_guard<std::mutex> lk(mtx_);
      for (const Listener& l : listeners_)
        if (l.type == std::type_index(typeid(E))) targets.push_back(l.fn);
    }
    for (auto& fn : targets) fn(&e);
  }

 private:
  struct Listener {
    ListenerId id;
    std::type_index type;
    std::function<void(const void*)> fn;
  };
  Interceptor* interceptor() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return interceptor_;
  }
  mutable std::mutex mtx_;
  std::vector<Listener> listeners_;
  Interceptor* interceptor_ = nullptr;
  ListenerId nextId_ = 0;
};

}  // namespace wa
