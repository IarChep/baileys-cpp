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

  template <class E>
  void emit(const E& e) const {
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
  mutable std::mutex mtx_;
  std::vector<Listener> listeners_;
  ListenerId nextId_ = 0;
};

}  // namespace wa
