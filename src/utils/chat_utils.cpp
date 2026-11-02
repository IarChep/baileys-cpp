#include "utils/chat_utils.h"

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "common.h"
#include "crypto/cipher.h"
#include "json.h"
#include "logger.h"
#include "utils/event_buffer.h"
#include "utils/generics.h"
#include "utils/proto_json.h"

namespace wa::utils {

using binary::BinaryNode;
using Op = proto::SyncdMutation_SyncdOperation;

namespace {
Bytes toBytes(const std::string& s) { return Bytes(s.begin(), s.end()); }
std::string toStr(const Bytes& b) { return std::string(b.begin(), b.end()); }
Bytes concat(std::initializer_list<const Bytes*> parts) {
  Bytes out;
  for (const Bytes* p : parts) out.insert(out.end(), p->begin(), p->end());
  return out;
}
Bytes to64BitNetworkOrder(int64_t e) {  // Buffer.writeUint32BE(e, 4): the low 32 bits
  Bytes b(8, 0);
  const uint32_t v = static_cast<uint32_t>(e);
  b[4] = static_cast<uint8_t>(v >> 24);
  b[5] = static_cast<uint8_t>(v >> 16);
  b[6] = static_cast<uint8_t>(v >> 8);
  b[7] = static_cast<uint8_t>(v);
  return b;
}
Bytes lastBytes(const std::string& s, size_t n) {
  return s.size() >= n ? Bytes(s.end() - n, s.end()) : Bytes(s.begin(), s.end());
}

// makeLtHashGenerator
class LtHashGenerator {
 public:
  LtHashGenerator(const Bytes& hash, std::map<std::string, Bytes> indexValueMap)
      : hash_(hash), map_(std::move(indexValueMap)) {}
  void mix(const Bytes& indexMac, const Bytes& valueMac, Op operation) {
    const std::string key = base64Encode(indexMac);
    auto prev = map_.find(key);
    const bool hadPrev = prev != map_.end();
    const Bytes prevMac = hadPrev ? prev->second : Bytes{};
    if (operation == proto::SyncdMutation_SyncdOperation_REMOVE) {
      // WA Web skips an unknown REMOVE; the LTHash check reports the mismatch
      if (!hadPrev) return;
      map_.erase(prev);
    } else {
      add_.push_back(valueMac);
      map_[key] = valueMac;
    }
    if (hadPrev) sub_.push_back(prevMac);
  }
  LtHashResult finish() { return {ltHashSubtractThenAdd(hash_, sub_, add_), map_}; }

 private:
  Bytes hash_;
  std::map<std::string, Bytes> map_;
  std::vector<Bytes> add_, sub_;
};

std::vector<std::string> parseIndex(const std::string& text) {
  std::vector<std::string> out;
  json::Doc d = orThrow(json::Doc::parse(text));
  json::forEachElement(d.root(), [&](yyjson_val* v) {
    if (yyjson_is_str(v)) out.push_back(orThrow(json::getString(v)));
    else if (yyjson_is_null(v)) out.emplace_back("");
    else out.push_back(json::toText(v));
  });
  return out;
}

std::string indexJson(const std::vector<std::string>& index) {  // JSON.stringify(index)
  json::Writer w;
  auto* arr = w.array();
  for (const auto& s : index) w.push(arr, w.str(s));
  return w.write(arr);
}

MutationKeys keysFor(const AppStateKeyFetcher& getKey, const std::string& keyIdB64, const char* what) {
  auto key = getKey(keyIdB64);
  if (!key) throw MissingAppStateKeyError("failed to find key \"" + keyIdB64 + "\" to decode " + what);
  return mutationKeys(toBytes(key->keydata()));
}
}  // namespace

const std::vector<WAPatchName>& allPatchNames() {
  static const std::vector<WAPatchName> names = {"critical_block", "critical_unblock_low", "regular_high",
                                                 "regular_low", "regular"};
  return names;
}

// ---------------------------------------------------------------- LTHash

Bytes ltHashSubtractThenAdd(const Bytes& base, const std::vector<Bytes>& subtract, const std::vector<Bytes>& add) {
  static const Bytes info = toBytes("WhatsApp Patch Integrity");
  Bytes out = base;
  out.resize(128, 0);
  auto apply = [&](const Bytes& item, int sign) {
    const Bytes expanded = crypto::hkdf(item, 128, {}, info);
    for (size_t i = 0; i < 128; i += 2) {
      const uint16_t a = static_cast<uint16_t>(out[i] | (out[i + 1] << 8));
      const uint16_t b = static_cast<uint16_t>(expanded[i] | (expanded[i + 1] << 8));
      const uint16_t r = static_cast<uint16_t>(sign > 0 ? a + b : a - b);
      out[i] = static_cast<uint8_t>(r);
      out[i + 1] = static_cast<uint8_t>(r >> 8);
    }
  };
  for (const Bytes& s : subtract) apply(s, -1);
  for (const Bytes& a : add) apply(a, +1);
  return out;
}

std::string LTHashState::toJson() const {
  json::Writer w;
  auto* o = w.object();
  w.set(o, "version", w.integer(version));
  w.set(o, "hash", w.buffer(hash));
  auto* map = w.object();
  for (const auto& [k, v] : indexValueMap) {
    auto* entry = w.object();
    w.set(entry, "valueMac", w.buffer(v));
    w.set(map, k, entry);
  }
  w.set(o, "indexValueMap", map);
  return w.write(o);
}

LTHashState LTHashState::fromJson(std::string_view text) {
  json::Doc d = orThrow(json::Doc::parse(text));
  LTHashState s;
  yyjson_val* v = json::get(d.root(), "version");
  s.version = yyjson_is_num(v) ? orThrow(json::getInt(v)) : 0;  // ensureLTHashStateVersion
  s.hash = orThrow(json::getBuffer(json::get(d.root(), "hash")));
  if (s.hash.empty()) s.hash = Bytes(128, 0);
  json::forEachMember(json::get(d.root(), "indexValueMap"), [&](std::string_view k, yyjson_val* e) {
    s.indexValueMap[std::string(k)] = orThrow(json::getBuffer(json::get(e, "valueMac")));
  });
  return s;
}

// ---------------------------------------------------------------- keys + MACs

MutationKeys mutationKeys(const Bytes& keyData) {
  const Bytes e = crypto::hkdf(keyData, 160, {}, toBytes("WhatsApp Mutation Keys"));
  auto slice = [&](size_t from) { return Bytes(e.begin() + from, e.begin() + from + 32); };
  return {slice(0), slice(32), slice(64), slice(96), slice(128)};
}

Bytes generateMac(Op operation, const Bytes& data, const Bytes& keyId, const Bytes& key) {
  Bytes keyData{static_cast<uint8_t>(operation == proto::SyncdMutation_SyncdOperation_SET ? 0x01 : 0x02)};
  keyData.insert(keyData.end(), keyId.begin(), keyId.end());
  Bytes last(8, 0);
  last[7] = static_cast<uint8_t>(keyData.size());
  const Bytes total = concat({&keyData, &data, &last});
  Bytes mac = crypto::hmacSha512(key, total);
  mac.resize(32);
  return mac;
}

Bytes generateSnapshotMac(const Bytes& ltHash, int64_t version, const WAPatchName& name, const Bytes& key) {
  const Bytes v = to64BitNetworkOrder(version), n = toBytes(name);
  return crypto::hmacSha256(key, concat({&ltHash, &v, &n}));
}

Bytes generatePatchMac(const Bytes& snapshotMac, const std::vector<Bytes>& valueMacs, int64_t version,
                       const WAPatchName& name, const Bytes& key) {
  Bytes total = snapshotMac;
  for (const Bytes& m : valueMacs) total.insert(total.end(), m.begin(), m.end());
  const Bytes v = to64BitNetworkOrder(version), n = toBytes(name);
  total.insert(total.end(), v.begin(), v.end());
  total.insert(total.end(), n.begin(), n.end());
  return crypto::hmacSha256(key, total);
}

Bytes aesEncryptPrefixedIv(const Bytes& plain, const Bytes& key) {
  const Bytes iv = crypto::randomBytes(16);
  const Bytes ct = crypto::aesCbcEncrypt(plain, key, iv);
  return concat({&iv, &ct});
}

Bytes aesDecryptPrefixedIv(const Bytes& data, const Bytes& key) {
  if (data.size() < 16) throw WaError("ciphertext too short");
  return orThrow(crypto::aesCbcDecrypt(Bytes(data.begin() + 16, data.end()), key, Bytes(data.begin(), data.begin() + 16)));
}

// ---------------------------------------------------------------- mutation map

void ChatMutationMap::set(const std::string& key, ChatMutation m) {
  auto [it, fresh] = items_.insert_or_assign(key, std::move(m));
  if (fresh) order_.push_back(key);
}

void ChatMutationMap::merge(const ChatMutationMap& other) {
  other.forEach([&](const ChatMutation& m) { set(m.syncAction.index(), m); });
}

// ---------------------------------------------------------------- encode

EncodedPatch encodeSyncdPatch(const WAPatchCreate& create, const std::string& myAppStateKeyId, const LTHashState& state,
                              const AppStateKeyFetcher& getKey) {
  std::optional<proto::Message_AppStateSyncKeyData> key;
  if (!myAppStateKeyId.empty()) key = getKey(myAppStateKeyId);
  if (!key) throw MissingAppStateKeyError("myAppStateKey (\"" + myAppStateKeyId + "\") not present");
  const Bytes encKeyId = base64Decode(myAppStateKeyId);

  const std::string index = indexJson(create.index);
  proto::SyncActionData data;
  data.set_index(index);
  *data.mutable_value() = create.syncAction;
  data.set_padding("");
  data.set_version(create.apiVersion);
  const MutationKeys keys = mutationKeys(toBytes(key->keydata()));

  const Bytes encValue = aesEncryptPrefixedIv(toBytes(data.SerializeAsString()), keys.valueEncryptionKey);
  const Bytes valueMac = generateMac(create.operation, encValue, encKeyId, keys.valueMacKey);
  const Bytes indexMac = crypto::hmacSha256(keys.indexKey, toBytes(index));

  LtHashGenerator gen(state.hash, state.indexValueMap);
  gen.mix(indexMac, valueMac, create.operation);
  LtHashResult r = gen.finish();
  EncodedPatch out;
  out.state.version = state.version + 1;
  out.state.hash = r.hash;
  out.state.indexValueMap = std::move(r.indexValueMap);

  const Bytes snapshotMac = generateSnapshotMac(out.state.hash, out.state.version, create.type, keys.snapshotMacKey);
  proto::SyncdPatch& patch = out.patch;
  patch.set_patchmac(
      toStr(generatePatchMac(snapshotMac, {valueMac}, out.state.version, create.type, keys.patchMacKey)));
  patch.set_snapshotmac(toStr(snapshotMac));
  patch.mutable_keyid()->set_id(toStr(encKeyId));
  auto* m = patch.add_mutations();
  m->set_operation(create.operation);
  m->mutable_record()->mutable_index()->set_blob(toStr(indexMac));
  m->mutable_record()->mutable_value()->set_blob(toStr(concat({&encValue, &valueMac})));
  m->mutable_record()->mutable_keyid()->set_id(toStr(encKeyId));
  out.state.indexValueMap[base64Encode(indexMac)] = valueMac;
  return out;
}

// ---------------------------------------------------------------- decode

LtHashResult decodeSyncdMutations(const std::vector<proto::SyncdMutation>& mutations, const LTHashState& initial,
                                  const AppStateKeyFetcher& getKey, const OnMutation& onMutation, bool validateMacs) {
  LtHashGenerator gen(initial.hash, initial.indexValueMap);
  std::map<std::string, MutationKeys> keyCache;
  for (const proto::SyncdMutation& mutation : mutations) {
    const Op operation = mutation.operation();
    const proto::SyncdRecord& record = mutation.record();
    const std::string keyIdB64 = base64Encode(toBytes(record.keyid().id()));
    auto cached = keyCache.find(keyIdB64);
    if (cached == keyCache.end()) cached = keyCache.emplace(keyIdB64, keysFor(getKey, keyIdB64, "mutation")).first;
    const MutationKeys& key = cached->second;

    const std::string& content = record.value().blob();
    if (content.size() < 32) continue;
    const Bytes encContent(content.begin(), content.end() - 32);
    const Bytes ogValueMac = lastBytes(content, 32);
    if (validateMacs && generateMac(operation, encContent, toBytes(record.keyid().id()), key.valueMacKey) != ogValueMac)
      continue;  // HMAC verification failed: skip the record

    Bytes plain;
    try {
      plain = aesDecryptPrefixedIv(encContent, key.valueEncryptionKey);
    } catch (...) {
      continue;  // undecryptable: skip instead of aborting
    }
    ChatMutation m;
    if (!m.syncAction.ParseFromArray(plain.data(), static_cast<int>(plain.size()))) continue;
    if (validateMacs &&
        crypto::hmacSha256(key.indexKey, toBytes(m.syncAction.index())) != toBytes(record.index().blob()))
      throw WaError("HMAC index verification failed");
    try {
      m.index = parseIndex(m.syncAction.index());
    } catch (...) {
      continue;
    }
    if (onMutation) onMutation(m);
    gen.mix(toBytes(record.index().blob()), ogValueMac, operation);
  }
  return gen.finish();
}

LtHashResult decodeSyncdPatch(const proto::SyncdPatch& patch, const WAPatchName& name, const LTHashState& initial,
                              const AppStateKeyFetcher& getKey, const OnMutation& onMutation, bool validateMacs) {
  if (validateMacs) {
    const MutationKeys mainKey = keysFor(getKey, base64Encode(toBytes(patch.keyid().id())), "patch");
    std::vector<Bytes> macs;
    for (const auto& m : patch.mutations()) macs.push_back(lastBytes(m.record().value().blob(), 32));
    const Bytes mac = generatePatchMac(toBytes(patch.snapshotmac()), macs,
                                       static_cast<int64_t>(patch.version().version()), name, mainKey.patchMacKey);
    if (mac != toBytes(patch.patchmac())) throw WaError("Invalid patch mac");
  }
  const std::vector<proto::SyncdMutation> mutations(patch.mutations().begin(), patch.mutations().end());
  return decodeSyncdMutations(mutations, initial, getKey, onMutation, validateMacs);
}

DecodedAppState decodeSyncdSnapshot(const WAPatchName& name, const proto::SyncdSnapshot& snapshot,
                                    const AppStateKeyFetcher& getKey, std::optional<int64_t> minimumVersion,
                                    bool validateMacs) {
  DecodedAppState out;
  out.state.version = static_cast<int64_t>(snapshot.version().version());
  const bool required = !minimumVersion || out.state.version > *minimumVersion;
  std::vector<proto::SyncdMutation> mutations;
  for (const auto& record : snapshot.records()) {  // a bare record is a SET
    proto::SyncdMutation m;
    m.set_operation(proto::SyncdMutation_SyncdOperation_SET);
    *m.mutable_record() = record;
    mutations.push_back(std::move(m));
  }
  LtHashResult r = decodeSyncdMutations(
      mutations, out.state, getKey,
      [&](const ChatMutation& m) {
        if (required) out.mutationMap.set(m.syncAction.index(), m);
      },
      validateMacs);
  out.state.hash = std::move(r.hash);
  out.state.indexValueMap = std::move(r.indexValueMap);
  if (validateMacs) {
    const MutationKeys keys = keysFor(getKey, base64Encode(toBytes(snapshot.keyid().id())), "mutation");
    if (generateSnapshotMac(out.state.hash, out.state.version, name, keys.snapshotMacKey) != toBytes(snapshot.mac()))
      log::warn("LTHash verification failed on snapshot " + name + ", continuing with partial state");
  }
  return out;
}

DecodedAppState decodePatches(const WAPatchName& name, std::vector<proto::SyncdPatch> patches,
                              const LTHashState& initial, const AppStateKeyFetcher& getKey,
                              const BlobDownloader& download, std::optional<int64_t> minimumVersion,
                              bool validateMacs) {
  DecodedAppState out;
  out.state = initial;
  for (proto::SyncdPatch& syncd : patches) {
    if (syncd.has_externalmutations()) {
      if (!download) throw WaError("external app-state patch needs a downloader");
      const Bytes data = download(syncd.externalmutations());
      proto::SyncdMutations ext;
      if (!ext.ParseFromArray(data.data(), static_cast<int>(data.size())))
        throw WaError("invalid external app-state patch");
      for (const auto& m : ext.mutations()) *syncd.add_mutations() = m;
    }
    const int64_t patchVersion = static_cast<int64_t>(syncd.version().version());
    out.state.version = patchVersion;
    const bool shouldMutate = !minimumVersion || patchVersion > *minimumVersion;
    LtHashResult r;
    try {
      r = decodeSyncdPatch(
          syncd, name, out.state, getKey,
          [&](const ChatMutation& m) {
            if (shouldMutate) out.mutationMap.set(m.syncAction.index(), m);
          },
          validateMacs);
    } catch (const MissingAppStateKeyError&) {
      throw;
    } catch (const std::exception& e) {
      log::warn("failed to decode " + name + " patch v" + std::to_string(patchVersion) + ", skipping: " + e.what());
      continue;
    }
    out.state.hash = std::move(r.hash);
    out.state.indexValueMap = std::move(r.indexValueMap);
    if (validateMacs) {
      const MutationKeys keys = keysFor(getKey, base64Encode(toBytes(syncd.keyid().id())), "mutation");
      if (generateSnapshotMac(out.state.hash, out.state.version, name, keys.snapshotMacKey) !=
          toBytes(syncd.snapshotmac())) {
        log::warn("LTHash verification failed for " + name + ", skipping remaining patches");
        break;
      }
    }
  }
  return out;
}

std::vector<CollectionPatches> extractSyncdPatches(const BinaryNode& result, const BlobDownloader& download) {
  std::vector<CollectionPatches> out;
  const BinaryNode* sync = binary::getChild(result, "sync");
  if (!sync) return out;
  for (const BinaryNode* collection : binary::getChildren(*sync, "collection")) {
    CollectionPatches c;
    c.name = binary::attrOr(*collection, "name");
    c.hasMorePatches = binary::attrOr(*collection, "has_more_patches") == "true";
    const BinaryNode* patchesNode = binary::getChild(*collection, "patches");
    if (const BinaryNode* snapshotNode = binary::getChild(*collection, "snapshot")) {
      if (const Bytes* content = std::get_if<Bytes>(&snapshotNode->content); content && !content->empty()) {
        proto::ExternalBlobReference ref;
        if (!ref.ParseFromArray(content->data(), static_cast<int>(content->size())))
          throw WaError("invalid snapshot reference");
        if (!download) throw WaError("app-state snapshot needs a downloader");
        const Bytes data = download(ref);
        proto::SyncdSnapshot snapshot;
        if (!snapshot.ParseFromArray(data.data(), static_cast<int>(data.size()))) throw WaError("invalid snapshot");
        c.snapshot = std::move(snapshot);
      }
    }
    const int64_t collectionVersion = parseInt(binary::attrOr(*collection, "version", "0")).value_or(0);
    for (const BinaryNode* p : binary::getChildren(patchesNode ? *patchesNode : *collection, "patch")) {
      const Bytes* content = std::get_if<Bytes>(&p->content);
      if (!content) continue;
      proto::SyncdPatch syncd;
      if (!syncd.ParseFromArray(content->data(), static_cast<int>(content->size()))) continue;
      if (!syncd.has_version() || !syncd.version().version())
        syncd.mutable_version()->set_version(static_cast<uint64_t>(collectionVersion + 1));
      c.patches.push_back(std::move(syncd));
    }
    out.push_back(std::move(c));
  }
  return out;
}

// ---------------------------------------------------------------- chat modifications

WAPatchCreate chatModificationToAppPatch(const ChatModification& mod, const std::string& jid) {
  auto messageRange = [&]() {
    proto::SyncActionValue_SyncActionMessageRange range;
    if (mod.lastMessages.empty()) return range;
    range.set_lastmessagetimestamp(mod.lastMessages.back().messageTimestamp);
    for (const LastMessage& m : mod.lastMessages) {
      if (m.key.id.empty() || m.key.remoteJid.empty()) throw WaError("Incomplete key", 400);
      if (binary::isJidGroup(m.key.remoteJid) && !m.key.fromMe && m.key.participant.empty())
        throw WaError("Expected not from me message to have participant", 400);
      if (!m.messageTimestamp) throw WaError("Missing timestamp in last message list", 400);
      WAMessageKey key = m.key;
      if (!key.participant.empty()) key.participant = binary::jidNormalizedUser(key.participant);
      // Baileys passes whole WAMessages here: only their key survives encoding
      *range.add_messages()->mutable_key() = key.toProto();
    }
    return range;
  };
  WAPatchCreate p;
  proto::SyncActionValue& a = p.syncAction;
  p.operation = proto::SyncdMutation_SyncdOperation_SET;
  if (mod.mute) {
    a.mutable_muteaction()->set_muted(*mod.mute != 0);
    if (*mod.mute) a.mutable_muteaction()->set_muteendtimestamp(*mod.mute);
    p.index = {"mute", jid};
    p.type = "regular_high";
    p.apiVersion = 2;
  } else if (mod.archive) {
    a.mutable_archivechataction()->set_archived(*mod.archive);
    *a.mutable_archivechataction()->mutable_messagerange() = messageRange();
    p.index = {"archive", jid};
    p.type = "regular_low";
    p.apiVersion = 3;
  } else if (mod.markRead) {
    a.mutable_markchatasreadaction()->set_read(*mod.markRead);
    *a.mutable_markchatasreadaction()->mutable_messagerange() = messageRange();
    p.index = {"markChatAsRead", jid};
    p.type = "regular_low";
    p.apiVersion = 3;
  } else if (mod.deleteForMe) {
    a.mutable_deletemessageformeaction()->set_deletemedia(mod.deleteForMe->deleteMedia);
    a.mutable_deletemessageformeaction()->set_messagetimestamp(mod.deleteForMe->timestamp);
    p.index = {"deleteMessageForMe", jid, mod.deleteForMe->key.id, mod.deleteForMe->key.fromMe ? "1" : "0", "0"};
    p.type = "regular_high";
    p.apiVersion = 3;
  } else if (mod.clear) {
    *a.mutable_clearchataction()->mutable_messagerange() = messageRange();
    p.index = {"clearChat", jid, "1", "0"};
    p.type = "regular_high";
    p.apiVersion = 6;
  } else if (mod.pin) {
    a.mutable_pinaction()->set_pinned(*mod.pin);
    p.index = {"pin_v1", jid};
    p.type = "regular_low";
    p.apiVersion = 5;
  } else if (mod.contact) {
    if (*mod.contact) *a.mutable_contactaction() = **mod.contact;
    else a.mutable_contactaction();
    p.index = {"contact", jid};
    p.type = "critical_unblock_low";
    p.apiVersion = 2;
    p.operation = *mod.contact ? proto::SyncdMutation_SyncdOperation_SET : proto::SyncdMutation_SyncdOperation_REMOVE;
  } else if (mod.disableLinkPreviews) {
    *a.mutable_privacysettingdisablelinkpreviewsaction() = *mod.disableLinkPreviews;
    p.index = {"setting_disableLinkPreviews"};
    p.type = "regular";
    p.apiVersion = 8;
  } else if (mod.star) {
    if (mod.star->messages.empty()) throw WaError("no message to star", 400);
    const auto& [id, fromMe] = mod.star->messages.front();
    a.mutable_staraction()->set_starred(mod.star->star);
    p.index = {"star", jid, id, fromMe ? "1" : "0", "0"};
    p.type = "regular_low";
    p.apiVersion = 2;
  } else if (mod.deleteChat) {
    *a.mutable_deletechataction()->mutable_messagerange() = messageRange();
    p.index = {"deleteChat", jid, "1"};
    p.type = "regular_high";
    p.apiVersion = 6;
  } else if (mod.pushNameSetting) {
    a.mutable_pushnamesetting()->set_name(*mod.pushNameSetting);
    p.index = {"setting_pushName"};
    p.type = "critical_block";
    p.apiVersion = 1;
  } else if (mod.quickReply) {
    auto* q = a.mutable_quickreplyaction();
    q->set_count(0);
    q->set_deleted(mod.quickReply->deleted);
    q->set_message(mod.quickReply->message);
    q->set_shortcut(mod.quickReply->shortcut);
    p.index = {"quick_reply",
               mod.quickReply->timestamp.empty() ? std::to_string(unixTimestampSeconds()) : mod.quickReply->timestamp};
    p.type = "regular";
    p.apiVersion = 2;
  } else if (mod.addLabel) {
    auto* l = a.mutable_labeleditaction();
    l->set_name(mod.addLabel->name);
    l->set_color(mod.addLabel->color);
    if (mod.addLabel->predefinedId) l->set_predefinedid(*mod.addLabel->predefinedId);
    l->set_deleted(mod.addLabel->deleted);
    p.index = {"label_edit", mod.addLabel->id};
    p.type = "regular";
    p.apiVersion = 3;
  } else if (mod.addChatLabel || mod.removeChatLabel) {
    a.mutable_labelassociationaction()->set_labeled(mod.addChatLabel.has_value());
    p.index = {"label_jid", mod.addChatLabel ? *mod.addChatLabel : *mod.removeChatLabel, jid};
    p.type = "regular";
    p.apiVersion = 3;
  } else if (mod.addMessageLabel || mod.removeMessageLabel) {
    const auto& [messageId, labelId] = mod.addMessageLabel ? *mod.addMessageLabel : *mod.removeMessageLabel;
    a.mutable_labelassociationaction()->set_labeled(mod.addMessageLabel.has_value());
    p.index = {"label_message", labelId, jid, messageId, "0", "0"};
    p.type = "regular";
    p.apiVersion = 3;
  } else {
    throw WaError("not supported", 400);
  }
  a.set_timestamp(unixTimestampMs());
  return p;
}

// ---------------------------------------------------------------- sync actions -> events

std::vector<Contact> contactsFromContactAction(const proto::SyncActionValue_ContactAction& action,
                                               const std::string& id) {
  Contact c;
  c.id = id;
  const std::string name = !action.fullname().empty()    ? action.fullname()
                           : !action.firstname().empty() ? action.firstname()
                                                         : action.username();
  if (!name.empty()) c.name = name;
  if (!action.username().empty()) c.username = action.username();
  if (!action.lidjid().empty()) c.lid = action.lidjid();
  if (binary::isPnUser(id)) c.phoneNumber = id;  // the PN is the index, not pnJid
  else if (!action.pnjid().empty()) c.phoneNumber = action.pnjid();
  return {c};
}

void processSyncAction(const ChatMutation& mutation, SyncActionContext& ctx) {
  EventEmitter& ev = *ctx.ev;
  const proto::SyncActionValue& action = mutation.syncAction.value();
  const bool hasValue = mutation.syncAction.has_value();
  auto idx = [&](size_t i) { return i < mutation.index.size() ? mutation.index[i] : std::string(); };
  const std::string type = idx(0), id = idx(1), msgId = idx(2), fromMe = idx(3);
  auto chatUpdate = [&]() {
    Chat c;
    c.set_id(id);
    return c;
  };

  // getChatUpdateConditional: during the initial sync an update applies once
  // its chat is in the buffered history / upserts (and, with a message range,
  // only if no newer message arrived since).
  auto conditional =
      [&](const std::optional<proto::SyncActionValue_SyncActionMessageRange>& range) -> ChatUpdateExtras {
    ChatUpdateExtras x;
    if (!ctx.isInitialSync) return x;
    x.conditional = [id, range](const BufferedEventData& d) -> std::optional<bool> {
      if (!d.historySets.chats.find(id) && !d.chatUpserts.find(id)) return std::nullopt;
      if (!range) return true;
      const int64_t last =
          range->lastmessagetimestamp() ? range->lastmessagetimestamp() : range->lastsystemmessagetimestamp();
      auto it = d.historySets.lastMessageRecvTimestamps.find(id);
      return last >= (it == d.historySets.lastMessageRecvTimestamps.end() ? 0 : it->second);
    };
    return x;
  };

  if (hasValue && action.has_muteaction()) {
    Chat c = chatUpdate();
    c.set_muteendtime(action.muteaction().muted() ? static_cast<uint64_t>(action.muteaction().muteendtimestamp()) : 0);
    ev.emit(ChatsUpdate{{c}, {conditional(std::nullopt)}});
  } else if ((hasValue && action.has_archivechataction()) || type == "archive" || type == "unarchive") {
    Chat c = chatUpdate();
    c.set_archived(action.has_archivechataction() ? action.archivechataction().archived() : type == "archive");
    std::optional<proto::SyncActionValue_SyncActionMessageRange> range;
    if (ctx.unarchiveChats && action.archivechataction().has_messagerange())
      range = action.archivechataction().messagerange();
    ev.emit(ChatsUpdate{{c}, {conditional(range)}});
  } else if (hasValue && action.has_markchatasreadaction()) {
    Chat c = chatUpdate();
    const bool read = action.markchatasreadaction().read();
    // the initial sync does not report chats as read (they are by default):
    // unreadCount null; else 0, or -1 (0xFFFFFFFF in the uint32) = marked unread
    ChatUpdateExtras x = conditional(action.markchatasreadaction().has_messagerange()
                                         ? std::optional(action.markchatasreadaction().messagerange())
                                         : std::nullopt);
    if (ctx.isInitialSync && read) x.unreadCountNull = true;
    else c.set_unreadcount(read ? 0 : static_cast<uint32_t>(-1));
    ev.emit(ChatsUpdate{{c}, {x}});
  } else if ((hasValue && action.has_deletemessageformeaction()) || type == "deleteMessageForMe") {
    WAMessageKey key;
    key.remoteJid = id;
    key.id = msgId;
    key.fromMe = fromMe == "1";
    ev.emit(MessagesDelete{{key}, std::nullopt, false});
  } else if (hasValue && action.has_contactaction()) {
    if (id.empty()) {
      log::warn("contactAction sync: missing id in index");
      return;
    }
    ev.emit(ContactsUpsert{contactsFromContactAction(action.contactaction(), id)});
    const std::string& lid = action.contactaction().lidjid();
    if (!lid.empty() && binary::isLidUser(lid) && binary::isPnUser(id)) ev.emit(LidMappingUpdate{lid, id});
  } else if (hasValue && action.has_pushnamesetting()) {
    const std::string& name = action.pushnamesetting().name();
    if (!name.empty() && ctx.meName != name && ctx.updateCreds)
      ctx.updateCreds([&](auth::AuthCreds& c) {
        if (c.me) c.me->name = name;
      });
  } else if (hasValue && action.has_pinaction()) {
    Chat c = chatUpdate();
    c.set_pinned(action.pinaction().pinned() ? static_cast<uint32_t>(action.timestamp()) : 0);
    ev.emit(ChatsUpdate{{c}, {conditional(std::nullopt)}});
  } else if (hasValue && action.has_unarchivechatssetting()) {
    const bool unarchive = action.unarchivechatssetting().unarchivechats();
    if (ctx.updateCreds) ctx.updateCreds([&](auth::AuthCreds& c) { c.accountSettings.unarchiveChats = unarchive; });
    ctx.unarchiveChats = unarchive;
    log::info(std::string("archive setting updated => ") + (unarchive ? "true" : "false"));
  } else if ((hasValue && action.has_staraction()) || type == "star") {
    const bool starred = action.has_staraction() ? action.staraction().starred() : mutation.index.back() == "1";
    WAMessageUpdate u;
    u.key.remoteJid = id;
    u.key.id = msgId;
    u.key.fromMe = fromMe == "1";
    u.update.set_starred(starred);
    ev.emit(MessagesUpdate{{u}});
  } else if ((hasValue && action.has_deletechataction()) || type == "deleteChat") {
    if (!ctx.isInitialSync) ev.emit(ChatsDelete{{id}});
  } else if (hasValue && action.has_labeleditaction()) {
    const auto& l = action.labeleditaction();
    LabelsEdit e;
    e.id = id;
    e.name = l.name();
    e.color = l.color();
    e.deleted = l.deleted();
    if (l.predefinedid()) e.predefinedId = std::to_string(l.predefinedid());
    ev.emit(e);
  } else if (hasValue && action.has_labelassociationaction()) {
    LabelsAssociation a;
    a.type = action.labelassociationaction().labeled() ? "add" : "remove";
    a.associationType = type == "label_jid" ? "label_jid" : "label_message";
    a.chatId = idx(2);
    a.labelId = idx(1);
    if (a.associationType == "label_message") a.messageId = idx(3);
    ev.emit(a);
  } else if (hasValue && action.has_localesetting() && !action.localesetting().locale().empty()) {
    json::Writer w;
    ev.emit(SettingsUpdate{"locale", w.write(w.str(action.localesetting().locale()))});
  } else if (hasValue && action.has_timeformataction()) {
    ev.emit(SettingsUpdate{"timeFormat", protoToJson(action.timeformataction())});
  } else if (hasValue && action.has_pnforlidchataction()) {
    if (!action.pnforlidchataction().pnjid().empty())
      ev.emit(LidMappingUpdate{id, action.pnforlidchataction().pnjid()});
  } else if (hasValue && action.has_privacysettingrelayallcalls()) {
    ev.emit(SettingsUpdate{"privacySettingRelayAllCalls", protoToJson(action.privacysettingrelayallcalls())});
  } else if (hasValue && action.has_statusprivacy()) {
    ev.emit(SettingsUpdate{"statusPrivacy", protoToJson(action.statusprivacy())});
  } else if (hasValue && action.has_lockchataction()) {
    ev.emit(ChatsLock{id, action.lockchataction().locked()});
  } else if (hasValue && action.has_privacysettingdisablelinkpreviewsaction()) {
    ev.emit(SettingsUpdate{"disableLinkPreviews", protoToJson(action.privacysettingdisablelinkpreviewsaction())});
  } else if (hasValue && action.has_notificationactivitysettingaction() &&
             action.notificationactivitysettingaction().has_notificationactivitysetting()) {
    json::Writer w;
    ev.emit(SettingsUpdate{
        "notificationActivitySetting",
        w.write(w.str(proto::SyncActionValue_NotificationActivitySettingAction_NotificationActivitySetting_Name(
            action.notificationactivitysettingaction().notificationactivitysetting())))});
  } else if (hasValue && action.has_lidcontactaction()) {
    const auto& l = action.lidcontactaction();
    Contact c;
    c.id = id;
    const std::string name = !l.fullname().empty()    ? l.fullname()
                             : !l.firstname().empty() ? l.firstname()
                                                      : l.username();
    if (!name.empty()) c.name = name;
    if (!l.username().empty()) c.username = l.username();
    c.lid = id;
    ev.emit(ContactsUpsert{{c}});
  } else if ((hasValue && action.has_stickeraction()) || type == "favoriteSticker") {
    StickerActionUpdate u;
    u.index = mutation.index;
    if (hasValue && action.has_stickeraction()) u.action = action.stickeraction();
    ev.emit(u);
  } else if (hasValue && action.has_privacysettingchannelspersonalisedrecommendationaction()) {
    ev.emit(SettingsUpdate{"channelsPersonalisedRecommendation",
                           protoToJson(action.privacysettingchannelspersonalisedrecommendationaction())});
  } else {
    // Baileys logs the whole action; name the action and its fields instead
    std::string fields;
    if (hasValue) {
      const auto* refl = action.GetReflection();
      std::vector<const google::protobuf::FieldDescriptor*> set;
      refl->ListFields(action, &set);
      for (const auto* f : set)
        if (f->name() != "timestamp") fields += (fields.empty() ? "" : ",") + std::string(f->name());
      if (!refl->GetUnknownFields(action).empty()) fields += fields.empty() ? "<unknown>" : ",<unknown>";
    }
    log::debug("unprocessable sync action '" + type + "' for " + (id.empty() ? "-" : id) + " (" +
               (hasValue ? (fields.empty() ? "empty value" : fields) : "no value") + ")");
  }
}

}  // namespace wa::utils
