#include "auth/prekeys.h"

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "common.h"

namespace wa::auth {

using binary::BinaryNode;
using binary::encodeBigEndian;
using binary::node;

BinaryNode xmppSignedPreKey(const SignedPreKey& key) {
  return node("skey", {},
              std::vector<BinaryNode>{node("id", {}, encodeBigEndian(key.keyId, 3)),
                                      node("value", {}, key.keyPair.pub),
                                      node("signature", {}, key.signature)});
}

BinaryNode xmppPreKey(const crypto::KeyPair& pair, uint32_t id) {
  return node("key", {},
              std::vector<BinaryNode>{node("id", {}, encodeBigEndian(id, 3)), node("value", {}, pair.pub)});
}

std::map<uint32_t, crypto::KeyPair> getNextPreKeys(AuthState& state, uint32_t count,
                                                   PreKeyUpdate& update) {
  const AuthCreds& creds = state.creds;
  // generateOrGetPreKeys
  const int64_t available = int64_t(creds.nextPreKeyId) - creds.firstUnuploadedPreKeyId;
  const int64_t remaining = int64_t(count) - available;
  const int64_t lastPreKeyId = int64_t(creds.nextPreKeyId) + remaining - 1;
  KeyDataSet newKeys;
  if (remaining > 0) {
    for (int64_t i = creds.nextPreKeyId; i <= lastPreKeyId; ++i)
      newKeys[KeyType::PreKey][std::to_string(i)] = encodeKeyPair(crypto::generateKeyPair());
  }
  update.nextPreKeyId = static_cast<uint32_t>(std::max<int64_t>(lastPreKeyId + 1, creds.nextPreKeyId));
  update.firstUnuploadedPreKeyId =
      static_cast<uint32_t>(std::max<int64_t>(creds.firstUnuploadedPreKeyId, lastPreKeyId + 1));
  if (!newKeys.empty()) state.keys->set(newKeys);

  // getPreKeys(keys, firstUnuploaded, firstUnuploaded + count)
  std::vector<std::string> ids;
  for (uint32_t id = creds.firstUnuploadedPreKeyId; id < creds.firstUnuploadedPreKeyId + count; ++id)
    ids.push_back(std::to_string(id));
  std::map<uint32_t, crypto::KeyPair> out;
  for (const auto& [id, text] : state.keys->get(KeyType::PreKey, ids))
    out[static_cast<uint32_t>(parseUint(id).value_or(0))] = decodeKeyPair(text);  // ids we asked for
  return out;
}

BinaryNode getNextPreKeysNode(AuthState& state, uint32_t count, PreKeyUpdate& update) {
  std::map<uint32_t, crypto::KeyPair> preKeys = getNextPreKeys(state, count, update);
  std::vector<BinaryNode> list;
  for (const auto& [id, kp] : preKeys) list.push_back(xmppPreKey(kp, id));
  const AuthCreds& creds = state.creds;
  return node("iq", {{"xmlns", "encrypt"}, {"type", "set"}, {"to", binary::kSWhatsAppNet}},
              std::vector<BinaryNode>{
                  node("registration", {}, encodeBigEndian(creds.registrationId)),
                  node("type", {}, Bytes{5}),  // KEY_BUNDLE_TYPE
                  node("identity", {}, creds.signedIdentityKey.pub),
                  node("list", {}, std::move(list)),
                  xmppSignedPreKey(creds.signedPreKey),
              });
}

}  // namespace wa::auth
