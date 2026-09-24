#include "signal/group/sender_key_state.h"

#include <algorithm>
#include <stdexcept>

namespace wa::signal {

// ---------------------------------------------------------- chain/message keys

SenderMessageKey::SenderMessageKey(uint32_t iteration, Bytes seed)
    : iteration_(iteration), seed_(std::move(seed)) {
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

// ---------------------------------------------------------------- state

SenderKeyState::SenderKeyState(uint32_t id, uint32_t iteration, Bytes chainKey,
                               Bytes signingPublic, Bytes signingPrivate) {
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
  if (s_.senderMessageKeys.size() > MAX_MESSAGE_KEYS)
    s_.senderMessageKeys.erase(s_.senderMessageKeys.begin());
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
  if (states_.size() > MAX_STATES) states_.erase(states_.begin());
}

void SenderKeyRecord::setSenderKeyState(uint32_t id, uint32_t iteration, const Bytes& chainKey,
                                        const KeyPair& signingKey) {
  states_.clear();
  states_.emplace_back(id, iteration, chainKey, signingKey.pubKey, signingKey.privKey);
}

namespace {

yyjson_mut_val* bufferJson(json::Writer& w, const Bytes& b) {
  yyjson_mut_val* o = w.object();
  w.set(o, "type", w.str("Buffer"));
  w.set(o, "data", w.str(base64Encode(b)));
  return o;
}

// Every shape a Buffer takes in Baileys' stores: BufferJSON {type,data:base64},
// Buffer.toJSON {type,data:[bytes]}, a Uint8Array's {"0":..,"1":..}, a bare
// array, or a base64 string. Missing/null -> empty (Buffer.from([])).
Bytes bufferFrom(yyjson_val* v) {
  if (json::isNullish(v)) return {};
  if (yyjson_is_str(v)) return base64Decode(json::getString(v));
  if (yyjson_is_arr(v)) {
    Bytes out;
    json::forEachElement(v, [&](yyjson_val* e) { out.push_back(static_cast<uint8_t>(json::getInt(e))); });
    return out;
  }
  if (yyjson_is_obj(v)) {
    if (yyjson_val* data = json::get(v, "data")) return bufferFrom(data);
    std::vector<std::pair<long, uint8_t>> items;  // numeric-key object
    json::forEachMember(v, [&](std::string_view k, yyjson_val* e) {
      items.emplace_back(std::stol(std::string(k)), static_cast<uint8_t>(json::getInt(e)));
    });
    std::sort(items.begin(), items.end());
    Bytes out;
    for (auto& [_, b] : items) out.push_back(b);
    return out;
  }
  throw std::runtime_error("unrecognised buffer encoding in sender key record");
}

uint32_t u32(yyjson_val* v) { return json::isNullish(v) ? 0 : static_cast<uint32_t>(json::getInt(v)); }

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
    w.set(chain, "seed", bufferJson(w, s.chainSeed));
    w.set(o, "senderChainKey", chain);
    yyjson_mut_val* signing = w.object();
    w.set(signing, "public", bufferJson(w, s.signingPublic));
    w.set(signing, "private", bufferJson(w, s.signingPrivate));
    w.set(o, "senderSigningKey", signing);
    yyjson_mut_val* keys = w.array();
    for (const auto& [iteration, seed] : s.senderMessageKeys) {
      yyjson_mut_val* k = w.object();
      w.set(k, "iteration", w.integer(iteration));
      w.set(k, "seed", bufferJson(w, seed));
      w.push(keys, k);
    }
    w.set(o, "senderMessageKeys", keys);
    w.push(arr, o);
  }
  return w.write(arr);
}

SenderKeyRecord SenderKeyRecord::deserialize(std::string_view text) {
  json::Doc doc(text);
  SenderKeyRecord record;
  json::forEachElement(doc.root(), [&](yyjson_val* o) {
    SenderKeyStateStructure s;
    s.senderKeyId = u32(json::get(o, "senderKeyId"));
    yyjson_val* chain = json::get(o, "senderChainKey");
    s.chainIteration = u32(json::get(chain, "iteration"));
    s.chainSeed = bufferFrom(json::get(chain, "seed"));
    yyjson_val* signing = json::get(o, "senderSigningKey");
    s.signingPublic = bufferFrom(json::get(signing, "public"));
    s.signingPrivate = bufferFrom(json::get(signing, "private"));
    json::forEachElement(json::get(o, "senderMessageKeys"), [&](yyjson_val* k) {
      s.senderMessageKeys.emplace_back(u32(json::get(k, "iteration")), bufferFrom(json::get(k, "seed")));
    });
    record.states_.emplace_back(std::move(s));
  });
  return record;
}

}  // namespace wa::signal
