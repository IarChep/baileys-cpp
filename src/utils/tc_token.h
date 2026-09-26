#pragma once
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "auth/keys.h"
#include "binary/node.h"
#include "signal/lid_mapping.h"

// Port of Baileys/src/Utils/tc-token-utils.ts (trusted-contact privacy tokens).
namespace wa::utils {

inline constexpr const char* kTcTokenIndexKey = "__index";

// Key-store value of 'tctoken': {token: Buffer, timestamp?: string, senderTimestamp?: number}
struct TcTokenEntry {
  Bytes token;
  std::optional<std::string> timestamp;
  std::optional<int64_t> senderTimestamp;
};
[[nodiscard]] std::string encodeTcToken(const TcTokenEntry& e);
[[nodiscard]] TcTokenEntry decodeTcToken(std::string_view json);

[[nodiscard]] std::vector<std::string> readTcTokenIndex(auth::SignalKeyStore& keys);
// The '__index' entry with `added` merged into the persisted list.
[[nodiscard]] std::string buildMergedTcTokenIndexWrite(auth::SignalKeyStore& keys, const std::vector<std::string>& added);

[[nodiscard]] bool isTcTokenExpired(std::optional<int64_t> timestamp);
[[nodiscard]] bool isTcTokenExpired(const std::optional<std::string>& timestamp);
[[nodiscard]] bool shouldSendNewTcToken(std::optional<int64_t> senderTimestamp);

[[nodiscard]] std::string resolveTcTokenJid(const std::string& jid, signal::LIDMappingStore& lids);
[[nodiscard]] std::string resolveIssuanceJid(const std::string& jid, bool issueToLid, signal::LIDMappingStore& lids);

// <tctoken t=..>token</tctoken> for a 1:1 send, appended to `baseContent`
// (nullopt when there is nothing to send). Clears expired tokens.
[[nodiscard]] std::optional<std::vector<binary::BinaryNode>> buildTcTokenFromJid(const std::string& jid, auth::SignalKeyStore& keys,
                                                                  signal::LIDMappingStore& lids,
                                                                  std::vector<binary::BinaryNode> baseContent = {});

// Stores the trusted_contact tokens of a <tokens> child (iq result or
// privacy_token notification). `onNewJidStored` gets each storage JID.
void storeTcTokensFromIqResult(const binary::BinaryNode& result, const std::string& fallbackJid,
                               auth::SignalKeyStore& keys, signal::LIDMappingStore& lids,
                               const std::function<void(const std::string&)>& onNewJidStored = {});

}  // namespace wa::utils
