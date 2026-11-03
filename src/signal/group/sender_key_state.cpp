#include "signal/group/sender_key_state.h"

#include <algorithm>
#include <stdexcept>

#include "crypto/cipher.h"

namespace wa::signal {

// ---------------------------------------------------------- chain/message keys

SenderMessageKey::SenderMessageKey(uint32_t iteration, Bytes seed) : iteration_(iteration), seed_(std::move(seed)) {
  const std::vector<Bytes> d = deriveSecrets(seed_, Bytes(32, 0), toBytes("WhisperGroup"));
  iv_.assign(d[0].begin(), d[0].begin() + 16);
  cipherKey_.assign(d[0].begin() + 16, d[0].end());
  cipherKey_.insert(cipherKey_.end(), d[1].begin(), d[1].begin() + 16);
}

SenderMessageKey SenderChainKey::getSenderMessageKey() const {
  return SenderMessageKey(iteration_, calculateMAC(chainKey_, Bytes{0x01}));
}

SenderChainKey SenderChainKey::getNext() const {
  return SenderChainKey(iteration_ + 1, calculateMAC(chainKey_, Bytes{0x02}));
}

std::pair<SenderMessageKey, SenderChainKey> SenderChainKey::advance() const {
  const crypto::HmacSha256 key(chainKey_);
  static constexpr uint8_t kMessageKeySeed[] = {0x01}, kChainKeySeed[] = {0x02};
  return {SenderMessageKey(iteration_, key.mac(kMessageKeySeed)),
          SenderChainKey(iteration_ + 1, key.mac(kChainKeySeed))};
}

// ---------------------------------------------------------------- state

SenderKeyState::SenderKeyState(uint32_t id, uint32_t iteration, Bytes chainKey, Bytes signingPublic,
                               Bytes signingPrivate) {
  s_.senderKeyId = id;
  s_.chainIteration = iteration;
  s_.chainSeed = std::move(chainKey);
  s_.signingPublic = std::move(signingPublic);
  s_.signingPrivate = std::move(signingPrivate);
}

void SenderKeyState::setSenderChainKey(const SenderChainKey& chainKey) {
  s_.chainIteration = chainKey.getIteration();
  s_.chainSeed = chainKey.getSeed();
}

Bytes SenderKeyState::getSigningKeyPublic() const {
  if (s_.signingPublic.size() == 32) {
    Bytes fixed{0x05};
    fixed.insert(fixed.end(), s_.signingPublic.begin(), s_.signingPublic.end());
    return fixed;
  }
  return s_.signingPublic;
}

bool SenderKeyState::hasSenderMessageKey(uint32_t iteration) const {
  return std::any_of(s_.senderMessageKeys.begin(), s_.senderMessageKeys.end(),
                     [&](const auto& k) { return k.first == iteration; });
}

void SenderKeyState::addSenderMessageKey(const SenderMessageKey& key) {
  s_.senderMessageKeys.emplace_back(key.getIteration(), key.getSeed());
  if (s_.senderMessageKeys.size() > kMaxMessageKeys) s_.senderMessageKeys.erase(s_.senderMessageKeys.begin());
}

std::optional<SenderMessageKey> SenderKeyState::removeSenderMessageKey(uint32_t iteration) {
  auto it = std::find_if(s_.senderMessageKeys.begin(), s_.senderMessageKeys.end(),
                         [&](const auto& k) { return k.first == iteration; });
  if (it == s_.senderMessageKeys.end()) return std::nullopt;
  SenderMessageKey key(it->first, it->second);
  s_.senderMessageKeys.erase(it);
  return key;
}

// ---------------------------------------------------------------- record

SenderKeyState* SenderKeyRecord::getSenderKeyState(std::optional<uint32_t> keyId) {
  if (!keyId) return states_.empty() ? nullptr : &states_.back();
  for (SenderKeyState& s : states_)
    if (s.getKeyId() == *keyId) return &s;
  return nullptr;
}

void SenderKeyRecord::addSenderKeyState(uint32_t id, uint32_t iteration, const Bytes& chainKey,
                                        const Bytes& signatureKey) {
  states_.emplace_back(id, iteration, chainKey, signatureKey, Bytes{});
  if (states_.size() > kMaxStates) states_.erase(states_.begin());
}

void SenderKeyRecord::setSenderKeyState(uint32_t id, uint32_t iteration, const Bytes& chainKey,
                                        const KeyPair& signingKey) {
  states_.clear();
  states_.emplace_back(id, iteration, chainKey, signingKey.pubKey, signingKey.privKey);
}

namespace {

Result<uint32_t> u32(yyjson_val* v) {
  if (json::isNullish(v)) return 0u;
  return json::getInt(v).transform([](int64_t n) { return static_cast<uint32_t>(n); });
}

}  // namespace

std::string SenderKeyRecord::serialize() const {
  json::Writer w;
  yyjson_mut_val* arr = w.array();
  for (const SenderKeyState& state : states_) {
    const SenderKeyStateStructure& s = state.getStructure();
    yyjson_mut_val* o = w.object();
    w.set(o, "senderKeyId", w.integer(s.senderKeyId));
    yyjson_mut_val* chain = w.object();
    w.set(chain, "iteration", w.integer(s.chainIteration));
    w.set(chain, "seed", w.buffer(s.chainSeed));
    w.set(o, "senderChainKey", chain);
    yyjson_mut_val* signing = w.object();
    w.set(signing, "public", w.buffer(s.signingPublic));
    w.set(signing, "private", w.buffer(s.signingPrivate));
    w.set(o, "senderSigningKey", signing);
    yyjson_mut_val* keys = w.array();
    for (const auto& [iteration, seed] : s.senderMessageKeys) {
      yyjson_mut_val* k = w.object();
      w.set(k, "iteration", w.integer(iteration));
      w.set(k, "seed", w.buffer(seed));
      w.push(keys, k);
    }
    w.set(o, "senderMessageKeys", keys);
    w.push(arr, o);
  }
  return w.write(arr);
}

Result<SenderKeyRecord> SenderKeyRecord::deserialize(std::string_view text) {
  WA_TRY(doc, json::Doc::parse(text));
  SenderKeyRecord record;
  WA_TRY_VOID(json::forEachElement(doc.root(), [&](yyjson_val* o) -> Result<void> {
    SenderKeyStateStructure s;
    WA_TRY(senderKeyId, u32(json::get(o, "senderKeyId")));
    yyjson_val* chain = json::get(o, "senderChainKey");
    WA_TRY(chainIteration, u32(json::get(chain, "iteration")));
    WA_TRY(chainSeed, json::getBuffer(json::get(chain, "seed")));
    yyjson_val* signing = json::get(o, "senderSigningKey");
    WA_TRY(signingPublic, json::getBuffer(json::get(signing, "public")));
    WA_TRY(signingPrivate, json::getBuffer(json::get(signing, "private")));
    s.senderKeyId = senderKeyId;
    s.chainIteration = chainIteration;
    s.chainSeed = std::move(chainSeed);
    s.signingPublic = std::move(signingPublic);
    s.signingPrivate = std::move(signingPrivate);
    WA_TRY_VOID(json::forEachElement(json::get(o, "senderMessageKeys"), [&](yyjson_val* k) -> Result<void> {
      WA_TRY(iteration, u32(json::get(k, "iteration")));
      WA_TRY(seed, json::getBuffer(json::get(k, "seed")));
      s.senderMessageKeys.emplace_back(iteration, std::move(seed));
      return {};
    }));
    record.states_.emplace_back(std::move(s));
    return {};
  }));
  return record;
}

}  // namespace wa::signal
