#pragma once
#include <memory>

#include "socket/messages_recv.h"

namespace wa::socket {

// The complete socket (Baileys makeWASocket). Later layers (business,
// communities, ...) extend this chain.
using WASocketFull = MessagesRecvSocket;

inline std::unique_ptr<WASocketFull> makeWASocket(auth::Config cfg, auth::AuthState& auth) {
  return std::make_unique<WASocketFull>(std::move(cfg), auth);
}

}  // namespace wa::socket
