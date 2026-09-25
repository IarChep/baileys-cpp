#include "utils/tc_token.h"

#include <regex>
#include <set>

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "json.h"
#include "utils/generics.h"

namespace wa::utils {

using namespace binary;

namespace {
constexpr int64_t TC_TOKEN_BUCKET_DURATION = 604800;  // 7 days
constexpr int64_t TC_TOKEN_NUM_BUCKETS = 4;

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
  json::Doc d(text);
  TcTokenEntry e;
  e.token = json::getBuffer(json::get(d.root(), "token"));
  if (auto* t = json::get(d.root(), "timestamp"); !json::isNullish(t)) {
    if (yyjson_is_str(t)) e.timestamp = json::getString(t);
    else if (yyjson_is_num(t)) e.timestamp = std::to_string(json::getInt(t));
  }
  if (auto* s = json::get(d.root(), "senderTimestamp"); !json::isNullish(s) && yyjson_is_num(s))
    e.senderTimestamp = json::getInt(s);
  return e;
}

std::vector<std::string> readTcTokenIndex(auth::SignalKeyStore& keys) {
  auto v = keys.getOne(auth::KeyType::TcToken, TC_TOKEN_INDEX_KEY);
  if (!v) return {};
  try {
    const Bytes token = decodeTcToken(*v).token;
    if (token.empty()) return {};
    json::Doc d(std::string_view(reinterpret_cast<const char*>(token.data()), token.size()));
    std::vector<std::string> out;
    json::forEachElement(d.root(), [&](yyjson_val* e) {
      if (yyjson_is_str(e)) {
        std::string s = json::getString(e);
        if (!s.empty() && s != TC_TOKEN_INDEX_KEY) out.push_back(std::move(s));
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
    if (!j.empty() && j != TC_TOKEN_INDEX_KEY && seen.insert(j).second) merged.push_back(j);
  json::Writer w;
  auto* arr = w.array();
  for (const auto& j : merged) w.push(arr, w.str(j));
  const std::string list = w.write(arr);
  return encodeTcToken({Bytes(list.begin(), list.end()), std::nullopt, std::nullopt});
}

bool isTcTokenExpired(std::optional<int64_t> ts) {
  if (!ts) return true;
  const int64_t now = unixTimestampSeconds();
  const int64_t cutoffBucket = now / TC_TOKEN_BUCKET_DURATION - (TC_TOKEN_NUM_BUCKETS - 1);
  return *ts < cutoffBucket * TC_TOKEN_BUCKET_DURATION;
}

bool isTcTokenExpired(const std::optional<std::string>& ts) {
  if (!ts) return true;
  try {
    return isTcTokenExpired(std::optional<int64_t>(std::stoll(*ts)));
  } catch (...) {
    return true;
  }
}

bool shouldSendNewTcToken(std::optional<int64_t> senderTimestamp) {
  if (!senderTimestamp) return true;
  return unixTimestampSeconds() / TC_TOKEN_BUCKET_DURATION > *senderTimestamp / TC_TOKEN_BUCKET_DURATION;
}

std::string resolveTcTokenJid(const std::string& jid, signal::LIDMappingStore& lids) {
  if (isLidUser(jid)) return jid;
  auto lid = lids.getLIDForPN(jid);
  return lid && !lid->empty() ? *lid : jid;
}

std::string resolveIssuanceJid(const std::string& jid, bool issueToLid, signal::LIDMappingStore& lids) {
  if (issueToLid) return resolveTcTokenJid(jid, lids);
  if (!isLidUser(jid)) return jid;
  auto pn = lids.getPNForLID(jid);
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
    auto raw = keys.getOne(auth::KeyType::TcToken, storageJid);
    std::optional<TcTokenEntry> entry;
    if (raw) entry = decodeTcToken(*raw);
    if (!entry || entry->token.empty() || !entry->timestamp || isTcTokenExpired(entry->timestamp)) {
      if (entry) {
        std::optional<std::string> cleared;
        if (entry->senderTimestamp) cleared = encodeTcToken({{}, std::nullopt, entry->senderTimestamp});
        keys.setOne(auth::KeyType::TcToken, storageJid, cleared);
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
    if (auto raw = keys.getOne(auth::KeyType::TcToken, storageJid)) existing = decodeTcToken(*raw);

    int64_t existingTs = 0, incomingTs = 0;
    try {
      if (existing && existing->timestamp) existingTs = std::stoll(*existing->timestamp);
    } catch (...) {
    }
    try {
      incomingTs = std::stoll(attrOr(*t, "t", "0"));
    } catch (...) {
    }
    if (!incomingTs) continue;
    if (existingTs > 0 && existingTs > incomingTs) continue;

    TcTokenEntry e = existing.value_or(TcTokenEntry{});
    e.token = *content;
    e.timestamp = attrOr(*t, "t");
    keys.setOne(auth::KeyType::TcToken, storageJid, encodeTcToken(e));
    if (onNewJidStored) onNewJidStored(storageJid);
  }
}

}  // namespace wa::utils
