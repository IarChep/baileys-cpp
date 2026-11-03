#pragma once
#include <map>

#include "auth/auth_state.h"
#include "binary/node.h"

// Port of the pre-key half of Baileys/src/Utils/signal.ts.
namespace wa::auth {

struct PreKeyUpdate {
  uint32_t nextPreKeyId;
  uint32_t firstUnuploadedPreKeyId;
};

[[nodiscard]] binary::BinaryNode xmppSignedPreKey(const SignedPreKey& key);
[[nodiscard]] binary::BinaryNode xmppPreKey(const crypto::KeyPair& pair, uint32_t id);

// generateOrGetPreKeys + getNextPreKeys: generates what is missing to have
// `count` unuploaded pre-keys, stores them, and returns them with the creds
// counters to apply.
// Fails when the key store does.
[[nodiscard]] Result<std::map<uint32_t, crypto::KeyPair>> getNextPreKeys(AuthState& state, uint32_t count,
                                                                         PreKeyUpdate& update);

// getNextPreKeysNode: the <iq xmlns="encrypt" type="set"> upload stanza.
[[nodiscard]] Result<binary::BinaryNode> getNextPreKeysNode(AuthState& state, uint32_t count, PreKeyUpdate& update);

}  // namespace wa::auth
