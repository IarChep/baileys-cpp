#pragma once
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "auth/keys.h"

// Port of Baileys/src/Signal/lid-mapping.ts: phone-number <-> LID user
// mappings, stored under 'lid-mapping' as "<pnUser>" -> "<lidUser>" and
// "<lidUser>_reverse" -> "<pnUser>".
namespace wa::signal {

struct LIDMapping {
  std::string pn;
  std::string lid;
  bool operator==(const LIDMapping&) const = default;
};

class LIDMappingStore {
 public:
  // Resolves unknown PNs through USync (socket's pnFromLIDUSync).
  using PnToLidFn = std::function<std::vector<LIDMapping>(const std::vector<std::string>& pnJids)>;

  LIDMappingStore(auth::TransactionalKeyStore& keys, PnToLidFn pnToLid = {})
      : keys_(keys), pnToLid_(std::move(pnToLid)) {}

  // Each fails when the key store does (a stored value that is not a JSON string included).
  Result<void> storeLIDPNMappings(const std::vector<LIDMapping>& pairs);

  [[nodiscard]] Result<std::optional<std::string>> getLIDForPN(const std::string& pn);
  // Device-specific LIDs for PN JIDs (the PN's device is carried over).
  [[nodiscard]] Result<std::vector<LIDMapping>> getLIDsForPNs(const std::vector<std::string>& pns);
  [[nodiscard]] Result<std::optional<std::string>> getPNForLID(const std::string& lid);
  [[nodiscard]] Result<std::vector<LIDMapping>> getPNsForLIDs(const std::vector<std::string>& lids);

  void close();

 private:
  std::optional<std::string> cached(const std::string& key);
  void remember(const std::string& pnUser, const std::string& lidUser);

  auth::TransactionalKeyStore& keys_;
  PnToLidFn pnToLid_;
  std::mutex mtx_;
  std::unordered_map<std::string, std::string> cache_;  // "pn:<user>" / "lid:<user>"
};

}  // namespace wa::signal
