#pragma once
#include <memory>

#include "socket/communities.h"

namespace wa::socket {

// The complete socket (Baileys makeWASocket). The business (M7) and
// newsletter (M6) layers will slot into this chain.
using WASocketFull = CommunitiesSocket;

inline std::unique_ptr<WASocketFull> makeWASocket(auth::Config cfg, auth::AuthState& auth) {
  return std::make_unique<WASocketFull>(std::move(cfg), auth);
}

}  // namespace wa::socket
