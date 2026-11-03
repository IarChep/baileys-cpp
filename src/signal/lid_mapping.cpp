#include "signal/lid_mapping.h"

#include <algorithm>
#include <map>
#include <set>

#include "binary/jid.h"

namespace wa::signal {

using binary::jidDecode;

std::optional<std::string> LIDMappingStore::cached(const std::string& key) {
  std::lock_guard<std::mutex> lk(mtx_);
  auto it = cache_.find(key);
  if (it == cache_.end()) return std::nullopt;
  return it->second;
}

void LIDMappingStore::remember(const std::string& pnUser, const std::string& lidUser) {
  std::lock_guard<std::mutex> lk(mtx_);
  cache_["pn:" + pnUser] = lidUser;
  cache_["lid:" + lidUser] = pnUser;
}

void LIDMappingStore::close() {
  std::lock_guard<std::mutex> lk(mtx_);
  cache_.clear();
}

Result<void> LIDMappingStore::storeLIDPNMappings(const std::vector<LIDMapping>& pairs) {
  struct Pair {
    std::string pnUser, lidUser;
  };
  std::vector<Pair> validated;
  for (const LIDMapping& p : pairs) {
    const bool ok =
        (binary::isLidUser(p.lid) && binary::isPnUser(p.pn)) || (binary::isPnUser(p.lid) && binary::isLidUser(p.pn));
    if (!ok) continue;  // "Invalid LID-PN mapping"
    auto l = jidDecode(p.lid), n = jidDecode(p.pn);
    if (l.server.empty() || n.server.empty()) continue;
    validated.push_back({n.user, l.user});
  }
  if (validated.empty()) return {};

  std::map<std::string, std::string> existing;
  std::vector<std::string> misses;
  for (const Pair& p : validated) {
    if (auto c = cached("pn:" + p.pnUser)) existing[p.pnUser] = *c;
    else misses.push_back(p.pnUser);
  }
  if (!misses.empty()) {
    WA_TRY(stored, keys_.get(auth::KeyType::LidMapping, misses));
    for (const auto& [pnUser, text] : stored) {
      WA_TRY(lidUser, auth::decodeString(text));
      existing[pnUser] = lidUser;
      remember(pnUser, lidUser);
    }
  }

  std::map<std::string, std::string> pairMap;
  for (const Pair& p : validated) {
    auto it = existing.find(p.pnUser);
    if (it != existing.end() && it->second == p.lidUser) continue;  // already stored
    pairMap[p.pnUser] = p.lidUser;
  }
  if (pairMap.empty()) return {};

  auth::KeyDataSet batch;
  for (const auto& [pnUser, lidUser] : pairMap) {
    batch[auth::KeyType::LidMapping][pnUser] = auth::encodeString(lidUser);
    batch[auth::KeyType::LidMapping][lidUser + "_reverse"] = auth::encodeString(pnUser);
  }
  WA_TRY_VOID(keys_.transaction([&]() { return keys_.set(batch); }, "lid-mapping"));
  for (const auto& [pnUser, lidUser] : pairMap) remember(pnUser, lidUser);
  return {};
}

Result<std::optional<std::string>> LIDMappingStore::getLIDForPN(const std::string& pn) {
  WA_TRY(r, getLIDsForPNs({pn}));
  if (r.empty()) return std::nullopt;
  return r.front().lid;
}

Result<std::vector<LIDMapping>> LIDMappingStore::getLIDsForPNs(const std::vector<std::string>& pns) {
  if (pns.empty()) return std::vector<LIDMapping>{};
  std::map<std::string, LIDMapping> successful;  // keyed by PN (JS object; order irrelevant)
  std::vector<std::string> order;
  auto add = [&](const std::string& pn, const LIDMapping& m) {
    if (!successful.count(pn)) order.push_back(pn);
    successful[pn] = m;
  };
  auto resolved = [&](const std::string& pn, const binary::FullJid& d, const std::string& lidUser) {
    if (lidUser.empty()) return;
    const int device = d.device;
    const std::string lid =
        lidUser + (device ? ":" + std::to_string(device) : "") + "@" + (d.server == "hosted" ? "hosted.lid" : "lid");
    add(pn, {pn, lid});
  };

  struct Pending {
    std::string pn, pnUser;
    binary::FullJid decoded;
  };
  std::vector<Pending> pending;
  for (const std::string& pn : pns) {
    if (!binary::isPnUser(pn) && !binary::isHostedPnUser(pn)) continue;
    auto d = jidDecode(pn);
    if (d.server.empty()) continue;
    if (auto c = cached("pn:" + d.user)) resolved(pn, d, *c);
    else pending.push_back({pn, d.user, d});
  }

  std::map<std::string, std::vector<int>> usyncFetch;  // normalized PN -> devices
  std::vector<std::string> usyncOrder;
  if (!pending.empty()) {
    std::set<std::string> users;
    for (const auto& p : pending) users.insert(p.pnUser);
    WA_TRY(stored, keys_.get(auth::KeyType::LidMapping, {users.begin(), users.end()}));
    for (const auto& [pnUser, text] : stored) {
      WA_TRY(lidUser, auth::decodeString(text));
      remember(pnUser, lidUser);
    }
    for (const auto& p : pending) {
      if (auto c = cached("pn:" + p.pnUser)) {
        resolved(p.pn, p.decoded, *c);
        continue;
      }
      std::string normalized = binary::jidNormalizedUser(p.pn);
      if (binary::isHostedPnUser(normalized)) normalized = p.pnUser + "@s.whatsapp.net";
      if (!usyncFetch.count(normalized)) usyncOrder.push_back(normalized);
      usyncFetch[normalized].push_back(p.decoded.device);
    }
  }

  if (!usyncFetch.empty() && pnToLid_) {
    std::vector<LIDMapping> result = pnToLid_(usyncOrder);  // also returns user-level pairs
    if (!result.empty()) {
      WA_TRY_VOID(storeLIDPNMappings(result));
      for (const LIDMapping& pair : result) {
        const std::string pnUser = jidDecode(pair.pn).user, lidUser = jidDecode(pair.lid).user;
        if (pnUser.empty() || lidUser.empty()) continue;
        auto devices = usyncFetch.find(pair.pn);
        if (devices == usyncFetch.end()) continue;
        for (int device : devices->second) {
          const std::string suffix = device ? ":" + std::to_string(device) : "";
          const std::string lid = lidUser + suffix + "@" + (device == 99 ? "hosted.lid" : "lid");
          const std::string pn = pnUser + suffix + "@" + (device == 99 ? "hosted" : "s.whatsapp.net");
          add(pn, {pn, lid});
        }
      }
    }
  }

  std::vector<LIDMapping> out;
  for (const auto& pn : order) out.push_back(successful[pn]);
  return out;
}

Result<std::optional<std::string>> LIDMappingStore::getPNForLID(const std::string& lid) {
  WA_TRY(r, getPNsForLIDs({lid}));
  if (r.empty()) return std::nullopt;
  return r.front().pn;
}

Result<std::vector<LIDMapping>> LIDMappingStore::getPNsForLIDs(const std::vector<std::string>& lids) {
  std::vector<LIDMapping> out;
  std::set<std::string> seen;
  auto resolved = [&](const std::string& lid, const binary::FullJid& d, const std::string& pnUser) {
    if (pnUser.empty() || !seen.insert(lid).second) return;
    // Baileys always writes the device here, ":0" included.
    const std::string pn = pnUser + ":" + std::to_string(d.device) + "@" +
                           (d.domainType == binary::kHostedLid ? "hosted" : "s.whatsapp.net");
    out.push_back({pn, lid});
  };
  struct Pending {
    std::string lid, lidUser;
    binary::FullJid decoded;
  };
  std::vector<Pending> pending;
  for (const std::string& lid : lids) {
    if (!binary::isLidUser(lid)) continue;
    auto d = jidDecode(lid);
    if (d.server.empty()) continue;
    if (auto c = cached("lid:" + d.user)) resolved(lid, d, *c);
    else pending.push_back({lid, d.user, d});
  }
  if (!pending.empty()) {
    std::set<std::string> keys;
    for (const auto& p : pending) keys.insert(p.lidUser + "_reverse");
    WA_TRY(stored, keys_.get(auth::KeyType::LidMapping, {keys.begin(), keys.end()}));
    for (const auto& p : pending) {
      std::optional<std::string> pnUser = cached("lid:" + p.lidUser);
      if (!pnUser) {
        auto it = stored.find(p.lidUser + "_reverse");
        if (it != stored.end()) {
          WA_TRY(decoded, auth::decodeString(it->second));
          pnUser = std::move(decoded);
          remember(*pnUser, p.lidUser);
        }
      }
      if (pnUser) resolved(p.lid, p.decoded, *pnUser);
    }
  }
  return out;
}

}  // namespace wa::signal
