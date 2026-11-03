#include "utils/tc_token.h"

#include <regex>
#include <set>

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "common.h"
#include "json.h"
#include "utils/generics.h"

namespace wa::utils {

using namespace binary;

namespace {
constexpr int64_t kTcTokenBucketDuration = 604800;  // 7 days
constexpr int64_t kTcTokenNumBuckets = 4;

bool isRegularUser(const std::string& jid) {
  if (jid.empty()) return false;
  const std::string user = jid.substr(0, jid.find('@'));
  if (user == "0") return false;  // PSA
  static const std::regex botPhone("^1313555\\d{4}$|^131655500\\d{2}$");
  if (std::regex_match(user, botPhone)) return false;
  if (isJidMetaAI(jid)) return false;
  return isPnUser(jid) || isLidUser(jid) || isHostedPnUser(jid) || isHostedLidUser(jid) ||
         (jid.size() >= 5 && jid.compare(jid.size() - 5, 5, "@c.us") == 0);
}
}  // namespace

std::string encodeTcToken(const TcTokenEntry& e) {
  json::Writer w;
  auto* o = w.object();
  w.set(o, "token", w.buffer(e.token));
  if (e.timestamp) w.set(o, "timestamp", w.str(*e.timestamp));
  if (e.senderTimestamp) w.set(o, "senderTimestamp", w.integer(*e.senderTimestamp));
  return w.write(o);
}

TcTokenEntry decodeTcToken(std::string_view text) {
  json::Doc d = orThrow(json::Doc::parse(text));
  TcTokenEntry e;
  e.token = orThrow(json::getBuffer(json::get(d.root(), "token")));
  if (auto* t = json::get(d.root(), "timestamp"); !json::isNullish(t)) {
    if (yyjson_is_str(t)) e.timestamp = orThrow(json::getString(t));
    else if (yyjson_is_num(t)) e.timestamp = std::to_string(orThrow(json::getInt(t)));
  }
  if (auto* s = json::get(d.root(), "senderTimestamp"); !json::isNullish(s) && yyjson_is_num(s))
    e.senderTimestamp = orThrow(json::getInt(s));
  return e;
}

std::vector<std::string> readTcTokenIndex(auth::SignalKeyStore& keys) {
  auto v = orThrow(keys.getOne(auth::KeyType::TcToken, kTcTokenIndexKey));
  if (!v) return {};
  try {
    const Bytes token = decodeTcToken(*v).token;
    if (token.empty()) return {};
    json::Doc d = orThrow(json::Doc::parse(std::string_view(reinterpret_cast<const char*>(token.data()), token.size())));
    std::vector<std::string> out;
    json::forEachElement(d.root(), [&](yyjson_val* e) {
      if (yyjson_is_str(e)) {
        std::string s = orThrow(json::getString(e));
        if (!s.empty() && s != kTcTokenIndexKey) out.push_back(std::move(s));
      }
    });
    return out;
  } catch (...) {
    return {};
  }
}

std::string buildMergedTcTokenIndexWrite(auth::SignalKeyStore& keys, const std::vector<std::string>& added) {
  std::vector<std::string> merged = readTcTokenIndex(keys);  // Set keeps insertion order
  std::set<std::string> seen(merged.begin(), merged.end());
  for (const auto& j : added)
    if (!j.empty() && j != kTcTokenIndexKey && seen.insert(j).second) merged.push_back(j);
  json::Writer w;
  auto* arr = w.array();
  for (const auto& j : merged) w.push(arr, w.str(j));
  const std::string list = w.write(arr);
  return encodeTcToken({Bytes(list.begin(), list.end()), std::nullopt, std::nullopt});
}

bool isTcTokenExpired(std::optional<int64_t> timestamp) {
  if (!timestamp) return true;
  const int64_t now = unixTimestampSeconds();
  const int64_t cutoffBucket = now / kTcTokenBucketDuration - (kTcTokenNumBuckets - 1);
  return *timestamp < cutoffBucket * kTcTokenBucketDuration;
}

bool isTcTokenExpired(const std::optional<std::string>& timestamp) {
  if (!timestamp) return true;
  const auto parsed = parseInt(*timestamp);
  return !parsed || isTcTokenExpired(parsed);
}

bool shouldSendNewTcToken(std::optional<int64_t> senderTimestamp) {
  if (!senderTimestamp) return true;
  return unixTimestampSeconds() / kTcTokenBucketDuration > *senderTimestamp / kTcTokenBucketDuration;
}

std::string resolveTcTokenJid(const std::string& jid, signal::LIDMappingStore& lids) {
  if (isLidUser(jid)) return jid;
  auto lid = orThrow(lids.getLIDForPN(jid));
  return lid && !lid->empty() ? *lid : jid;
}

std::string resolveIssuanceJid(const std::string& jid, bool issueToLid, signal::LIDMappingStore& lids) {
  if (issueToLid) return resolveTcTokenJid(jid, lids);
  if (!isLidUser(jid)) return jid;
  auto pn = orThrow(lids.getPNForLID(jid));
  return pn && !pn->empty() ? *pn : jid;
}

std::optional<std::vector<BinaryNode>> buildTcTokenFromJid(const std::string& jid, auth::SignalKeyStore& keys,
                                                           signal::LIDMappingStore& lids,
                                                           std::vector<BinaryNode> baseContent) {
  auto result = [&]() -> std::optional<std::vector<BinaryNode>> {
    if (baseContent.empty()) return std::nullopt;
    return baseContent;
  };
  try {
    const std::string storageJid = resolveTcTokenJid(jid, lids);
    auto raw = orThrow(keys.getOne(auth::KeyType::TcToken, storageJid));
    std::optional<TcTokenEntry> entry;
    if (raw) entry = decodeTcToken(*raw);
    if (!entry || entry->token.empty() || !entry->timestamp || isTcTokenExpired(entry->timestamp)) {
      if (entry) {
        std::optional<std::string> cleared;
        if (entry->senderTimestamp) cleared = encodeTcToken({{}, std::nullopt, entry->senderTimestamp});
        orThrow(keys.setOne(auth::KeyType::TcToken, storageJid, cleared));
      }
      return result();
    }
    baseContent.push_back(node("tctoken", {{"t", *entry->timestamp}}, entry->token));
    return baseContent;
  } catch (...) {
    return result();
  }
}

void storeTcTokensFromIqResult(const BinaryNode& result, const std::string& fallbackJid, auth::SignalKeyStore& keys,
                               signal::LIDMappingStore& lids,
                               const std::function<void(const std::string&)>& onNewJidStored) {
  const BinaryNode* tokens = getChild(result, "tokens");
  if (!tokens) return;
  for (const BinaryNode* t : getChildren(*tokens, "token")) {
    const Bytes* content = std::get_if<Bytes>(&t->content);
    if (attrOr(*t, "type") != "trusted_contact" || !content) continue;
    const std::string rawJid = jidNormalizedUser(!fallbackJid.empty() ? fallbackJid : attrOr(*t, "jid"));
    if (!isRegularUser(rawJid)) continue;
    const std::string storageJid = resolveTcTokenJid(rawJid, lids);
    std::optional<TcTokenEntry> existing;
    if (auto raw = orThrow(keys.getOne(auth::KeyType::TcToken, storageJid))) existing = decodeTcToken(*raw);

    const int64_t existingTs = existing && existing->timestamp ? parseInt(*existing->timestamp).value_or(0) : 0;
    const int64_t incomingTs = parseInt(attrOr(*t, "t", "0")).value_or(0);
    if (!incomingTs) continue;
    if (existingTs > 0 && existingTs > incomingTs) continue;

    TcTokenEntry e = existing.value_or(TcTokenEntry{});
    e.token = *content;
    e.timestamp = attrOr(*t, "t");
    orThrow(keys.setOne(auth::KeyType::TcToken, storageJid, encodeTcToken(e)));
    if (onNewJidStored) onNewJidStored(storageJid);
  }
}

}  // namespace wa::utils
